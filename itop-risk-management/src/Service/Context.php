<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * Request-wide flags shared by the services and the event listener.
 */
final class Context
{
	/** > 0 while the module writes objects in bulk (import, copy): listeners only validate and compute local values. */
	private static int $iBulk = 0;
	/** > 0 while values are propagated (threat assessment, global siblings): no manual-change detection, no re-sync. */
	private static int $iPropagating = 0;

	public static function IsBulk(): bool
	{
		return self::$iBulk > 0;
	}

	public static function IsPropagating(): bool
	{
		return self::$iPropagating > 0;
	}

	/**
	 * @template T
	 * @param callable():T $fCallback
	 * @return T
	 */
	public static function Bulk(callable $fCallback)
	{
		self::$iBulk++;
		try {
			return $fCallback();
		} finally {
			self::$iBulk--;
		}
	}

	/**
	 * @template T
	 * @param callable():T $fCallback
	 * @return T
	 */
	public static function Propagating(callable $fCallback)
	{
		self::$iPropagating++;
		try {
			return $fCallback();
		} finally {
			self::$iPropagating--;
		}
	}
}
