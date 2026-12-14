<?php
/**
 * Minimaler Leser für MMDB-Dateien (MaxMind-DB-Format, z. B. DB-IP/GeoLite2 „Country“). Ohne Abhängigkeiten,
 * liest die Datei stückweise (kein Laden ins RAM).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * MMDB-Leser.
 */
class Mmdb {
	const MARKER = "\xAB\xCD\xEFMaxMind.com";

	/** @var resource */
	private $fh;
	/** @var array */
	private $meta;
	/** @var int */
	private $tree_size;
	/** @var int */
	private $data_start;
	/** @var int|null */
	private $v4_start;
	/** @var int Restliche erlaubte Werte je Lesevorgang (Schutz vor manipulierten Dateien). */
	private $budget = 0;

	/**
	 * Datei öffnen und Kopfdaten lesen.
	 *
	 * @param string $file Pfad.
	 * @throws \RuntimeException Bei ungültiger Datei.
	 */
	public function __construct( $file ) {
		$fh = is_readable( $file ) ? @fopen( $file, 'rb' ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
		if ( ! $fh ) {
			throw new \RuntimeException( 'MMDB nicht lesbar' );
		}
		$this->fh = $fh;
		$size     = filesize( $file );
		$tail     = max( 0, $size - 131072 );
		fseek( $fh, $tail );
		$buf = (string) fread( $fh, 131072 ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$pos = strrpos( $buf, self::MARKER );
		if ( false === $pos ) {
			throw new \RuntimeException( 'Kein MMDB-Kopf' );
		}
		$meta_start = $tail + $pos + strlen( self::MARKER );
		$this->budget = 5000;
		$m            = $this->decode( $meta_start );
		$this->meta = is_array( $m[0] ) ? $m[0] : array();
		foreach ( array( 'node_count', 'record_size', 'ip_version' ) as $k ) {
			if ( empty( $this->meta[ $k ] ) ) {
				throw new \RuntimeException( 'MMDB-Kopf unvollständig' );
			}
		}
		if ( ! in_array( (int) $this->meta['record_size'], array( 24, 28, 32 ), true ) ) {
			throw new \RuntimeException( 'record_size nicht unterstützt' );
		}
		$this->tree_size  = (int) ( ( $this->meta['record_size'] * 2 / 8 ) * $this->meta['node_count'] );
		$this->data_start = $this->tree_size + 16;
	}

	public function __destruct() {
		if ( is_resource( $this->fh ) ) {
			fclose( $this->fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
	}

	/**
	 * Kopfdaten (database_type, build_epoch, …).
	 *
	 * @return array
	 */
	public function meta() {
		return $this->meta;
	}

	/**
	 * Datensatz zu einer IP.
	 *
	 * @param string $ip IPv4 oder IPv6.
	 * @return array|null
	 */
	public function get( $ip ) {
		$bin = @inet_pton( (string) $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $bin ) {
			return null;
		}
		$v6 = 16 === strlen( $bin );
		if ( $v6 && 4 === (int) $this->meta['ip_version'] ) {
			return null;
		}
		$bits = strlen( $bin ) * 8;
		$node = 0;
		$i    = 0;
		if ( ! $v6 && 6 === (int) $this->meta['ip_version'] ) {
			$node = $this->v4_start();
			$i    = 0;
		}
		$count = (int) $this->meta['node_count'];
		for ( ; $i < $bits && $node < $count; $i++ ) {
			$bit  = ( ord( $bin[ $i >> 3 ] ) >> ( 7 - ( $i & 7 ) ) ) & 1;
			$node = $this->record( $node, $bit );
		}
		if ( $node === $count ) {
			return null; // Kein Eintrag.
		}
		if ( $node < $count ) {
			return null;
		}
		$offset       = $node - $count - 16 + $this->data_start;
		$this->budget = 400;
		$d            = $this->decode( $offset );
		return is_array( $d[0] ) ? $d[0] : null;
	}

	/**
	 * Zweibuchstabiger Ländercode (country.iso_code, sonst registered_country).
	 *
	 * @param string $ip IP.
	 * @return string Leer, wenn unbekannt.
	 */
	public function country( $ip ) {
		$r = $this->get( $ip );
		foreach ( array( 'country', 'registered_country' ) as $k ) {
			if ( isset( $r[ $k ]['iso_code'] ) && preg_match( '/^[A-Z]{2}$/', (string) $r[ $k ]['iso_code'] ) ) {
				return (string) $r[ $k ]['iso_code'];
			}
		}
		return '';
	}

	/**
	 * Startknoten für IPv4 in einem IPv6-Baum (96 Nullbits).
	 *
	 * @return int
	 */
	private function v4_start() {
		if ( null === $this->v4_start ) {
			$node  = 0;
			$count = (int) $this->meta['node_count'];
			for ( $i = 0; $i < 96 && $node < $count; $i++ ) {
				$node = $this->record( $node, 0 );
			}
			$this->v4_start = $node;
		}
		return $this->v4_start;
	}

	/**
	 * Eintrag (links 0 / rechts 1) eines Knotens.
	 *
	 * @param int $node Knoten.
	 * @param int $bit  0 oder 1.
	 * @return int
	 */
	private function record( $node, $bit ) {
		$rs   = (int) $this->meta['record_size'];
		$base = (int) ( $node * $rs / 4 );
		$b    = $this->read( $base, (int) ( $rs / 4 ) );
		if ( 24 === $rs ) {
			$o = $bit ? 3 : 0;
			return ( ord( $b[ $o ] ) << 16 ) | ( ord( $b[ $o + 1 ] ) << 8 ) | ord( $b[ $o + 2 ] );
		}
		if ( 32 === $rs ) {
			$o = $bit ? 4 : 0;
			return ( ord( $b[ $o ] ) << 24 ) | ( ord( $b[ $o + 1 ] ) << 16 ) | ( ord( $b[ $o + 2 ] ) << 8 ) | ord( $b[ $o + 3 ] );
		}
		// 28 Bit: mittleres Byte teilt sich auf.
		$mid = ord( $b[3] );
		if ( $bit ) {
			return ( ( $mid & 0x0F ) << 24 ) | ( ord( $b[4] ) << 16 ) | ( ord( $b[5] ) << 8 ) | ord( $b[6] );
		}
		return ( ( $mid & 0xF0 ) << 20 ) | ( ord( $b[0] ) << 16 ) | ( ord( $b[1] ) << 8 ) | ord( $b[2] );
	}

	/**
	 * Bytes lesen.
	 *
	 * @param int $pos Absolute Position.
	 * @param int $len Länge.
	 * @return string
	 * @throws \RuntimeException Bei zu kurzer Datei.
	 */
	private function read( $pos, $len ) {
		fseek( $this->fh, $pos );
		$b = (string) fread( $this->fh, $len ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( strlen( $b ) !== $len ) {
			throw new \RuntimeException( 'MMDB abgeschnitten' );
		}
		return $b;
	}

	/**
	 * Wert dekodieren.
	 *
	 * @param int $pos    Absolute Position.
	 * @param int $depth  Schutz vor Endlosschleifen.
	 * @return array [ Wert, nächste Position ].
	 * @throws \RuntimeException Bei Fehlern.
	 */
	private function decode( $pos, $depth = 0 ) {
		if ( $depth > 16 || --$this->budget < 0 ) {
			throw new \RuntimeException( 'MMDB zu tief oder zu groß' );
		}
		$ctrl = ord( $this->read( $pos, 1 ) );
		++$pos;
		$type = $ctrl >> 5;
		if ( 1 === $type ) { // Zeiger.
			$size = ( $ctrl >> 3 ) & 3;
			$vv   = $ctrl & 7;
			$n    = $size + 1;
			$b    = $this->read( $pos, $n );
			$pos += $n;
			$val  = 0;
			for ( $i = 0; $i < $n; $i++ ) {
				$val = ( $val << 8 ) | ord( $b[ $i ] );
			}
			if ( 0 === $size ) {
				$val |= $vv << 8;
			} elseif ( 1 === $size ) {
				$val = ( ( $vv << 16 ) | $val ) + 2048;
			} elseif ( 2 === $size ) {
				$val = ( ( $vv << 24 ) | $val ) + 526336;
			} else {
				$val = ord( $b[0] ) << 24 | ord( $b[1] ) << 16 | ord( $b[2] ) << 8 | ord( $b[3] );
			}
			$r = $this->decode( $this->data_start + $val, $depth + 1 );
			return array( $r[0], $pos );
		}
		if ( 0 === $type ) { // Erweiterter Typ.
			$type = 7 + ord( $this->read( $pos, 1 ) );
			++$pos;
		}
		$size = $ctrl & 31;
		if ( $size >= 29 ) {
			$n    = $size - 28;
			$b    = $this->read( $pos, $n );
			$pos += $n;
			$v    = 0;
			for ( $i = 0; $i < $n; $i++ ) {
				$v = ( $v << 8 ) | ord( $b[ $i ] );
			}
			$size = 29 === $size ? 29 + $v : ( 30 === $size ? 285 + $v : 65821 + $v );
		}
		if ( $size > 8192 ) {
			throw new \RuntimeException( 'MMDB-Wert zu groß' );
		}
		switch ( $type ) {
			case 2: // UTF-8.
				return array( $size ? $this->read( $pos, $size ) : '', $pos + $size );
			case 3: // double.
				$u = unpack( 'E', $this->read( $pos, 8 ) );
				return array( $u[1], $pos + 8 );
			case 15: // float.
				$u = unpack( 'G', $this->read( $pos, 4 ) );
				return array( $u[1], $pos + 4 );
			case 4: // bytes.
				return array( $size ? $this->read( $pos, $size ) : '', $pos + $size );
			case 5:
			case 6:
			case 8:
			case 9:
			case 10:
				$v = 0;
				if ( $size ) {
					$b = $this->read( $pos, $size );
					for ( $i = 0; $i < $size; $i++ ) {
						$v = ( $v << 8 ) | ord( $b[ $i ] );
					}
				}
				return array( $v, $pos + $size );
			case 7: // Map.
				$out = array();
				for ( $i = 0; $i < $size; $i++ ) {
					$k   = $this->decode( $pos, $depth + 1 );
					$v   = $this->decode( $k[1], $depth + 1 );
					$pos = $v[1];
					if ( is_string( $k[0] ) ) {
						$out[ $k[0] ] = $v[0];
					}
				}
				return array( $out, $pos );
			case 11: // Array.
				$out = array();
				for ( $i = 0; $i < $size; $i++ ) {
					$v     = $this->decode( $pos, $depth + 1 );
					$pos   = $v[1];
					$out[] = $v[0];
				}
				return array( $out, $pos );
			case 14: // boolean.
				return array( (bool) $size, $pos );
			default:
				throw new \RuntimeException( 'MMDB-Typ ' . $type . ' nicht unterstützt' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- interne Meldung, wird nicht ausgegeben
		}
	}
}
