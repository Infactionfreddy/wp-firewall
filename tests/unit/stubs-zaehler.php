<?php
// Ersatz für Blocklist und Log (ohne Datenbank): Zähler im Speicher, Aufrufe werden mitgeschrieben.
namespace FGShield {
	class Blocklist {
		public static $counters = array();
		public static $added    = array();
		public static $blocked  = array();
		public static function find( $ip ) {
			return self::$blocked[ $ip ] ?? null;
		}
		public static function increment( $key, $window ) {
			self::$counters[ $key ] = ( self::$counters[ $key ] ?? 0 ) + 1;
			return self::$counters[ $key ];
		}
		public static function add( $ip, $reason = 'manual', $duration = 0, $note = '' ) {
			self::$added[] = array( $ip, $reason );
			return true;
		}
		public static function reset( $key ) {
			unset( self::$counters[ $key ] );
		}
		public static function count( $key ) {
			return self::$counters[ $key ] ?? 0;
		}
		public static function clear() {
			self::$counters = array();
			self::$added    = array();
		}
	}

	class Log {
		const INFO     = 1;
		const WARNING  = 2;
		const CRITICAL = 3;
		public static $rows = array();
		public static function add( $event, $message = '', array $args = array() ) {
			self::$rows[] = array( 'event' => $event, 'message' => $message, 'args' => $args );
			return count( self::$rows );
		}
		public static function bump( $id, $message ) {
			self::$rows[ $id - 1 ]['message'] = $message;
		}
		public static function events() {
			return array_column( self::$rows, 'event' );
		}
	}
}
