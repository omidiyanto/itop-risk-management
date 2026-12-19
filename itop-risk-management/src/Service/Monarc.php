<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * MONARC codes and their iTop equivalents (used by the knowledge base import and the analysis import/export).
 */
final class Monarc
{
	public const VERSION = '2.14.3';

	/** ScaleImpactType::SCALE_TYPE_* => impact type code */
	public const IMPACT_TYPE_CODES = [1 => 'C', 2 => 'I', 3 => 'A', 4 => 'R', 5 => 'O', 6 => 'L', 7 => 'F', 8 => 'P'];
	public const CID_CODES = ['C', 'I', 'A'];

	/** Scale::TYPE_* => RiskScaleComment.scale */
	public const SCALE_TYPES = [1 => 'impact', 2 => 'threat', 3 => 'vulnerability'];

	/** Default compliance levels of the statement of applicability (MONARC migration 20220510110500) */
	public const SOA_SCALE = [
		0 => ['Non-existent', '#FFFFFF'],
		1 => ['Initial', '#FD661F'],
		2 => ['Managed', '#FD661F'],
		3 => ['Defined', '#FFBC1C'],
		4 => ['Quantitatively managed', '#FFBC1C'],
		5 => ['Optimized', '#D6F107'],
	];

	/** Default impact types when no model is available */
	public const DEFAULT_IMPACT_TYPES = [
		'C' => 'Confidentiality', 'I' => 'Integrity', 'A' => 'Availability', 'R' => 'Reputation',
		'O' => 'Operational', 'L' => 'Legal', 'F' => 'Financial', 'P' => 'Personal',
	];

	// 5 (not treated) is what MONARC writes today, 0 (not set) comes from older files
	public const KIND_OF_MEASURE = [5 => 'not_treated', 1 => 'reduction', 2 => 'refused', 3 => 'accepted', 4 => 'shared', 0 => 'not_treated'];
	public const TREND = [0 => 'none', 1 => 'neutral', 2 => 'increasing', 3 => 'strongly_increasing'];
	public const REVIEW_FREQUENCY = [
		'Monthly' => 'monthly', 'Quarterly' => 'quarterly', 'Semi-annually' => 'semi_annually', 'Annually' => 'annually', 'On trigger' => 'on_trigger',
	];
	public const IMPORTANCE = [1 => 'low', 2 => 'medium', 3 => 'high'];
	public const INSTANCE_LEVEL = [1 => 'root', 2 => 'leaf', 3 => 'inter'];
	public const DELIVERABLE_TYPES = [
		1 => 'context_validation', 2 => 'context_modelling', 3 => 'final_report', 4 => 'implementation_plan',
		5 => 'soa', 6 => 'record', 7 => 'all_records',
	];
	public const RETENTION_MODES = ['day(s)' => 'days', 'month(s)' => 'months', 'year(s)' => 'years'];

	/** Reverse lookup: iTop value => MONARC code (first match). */
	public static function ToMonarc(array $aMap, $value, $default = null)
	{
		$key = array_search($value, $aMap, true);

		return $key === false ? $default : $key;
	}

	/**
	 * Decrypts a MONARC export protected by a password (AES-256-CBC with the SHA-512 of the password,
	 * older files: AES-256-ECB with its MD5), as MONARC does.
	 */
	public static function Decrypt(string $sData, string $sPassword): ?string
	{
		$sResult = openssl_decrypt($sData, 'AES-256-CBC', hash('sha512', $sPassword), 0, str_repeat("\0", 16));
		if ($sResult === false || json_decode($sResult) === null) {
			$sResult = openssl_decrypt($sData, 'AES-256-ECB', hash('md5', $sPassword));
		}

		return ($sResult === false || $sResult === '') ? null : $sResult;
	}

	/** Random UUID (version 4), the identifier MONARC gives to knowledge base items. */
	public static function Uuid(): string
	{
		$sBytes = random_bytes(16);
		$sBytes[6] = chr(ord($sBytes[6]) & 0x0f | 0x40);
		$sBytes[8] = chr(ord($sBytes[8]) & 0x3f | 0x80);

		return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($sBytes), 4));
	}

	public static function Encrypt(string $sData, string $sPassword): string
	{
		return openssl_encrypt($sData, 'AES-256-CBC', hash('sha512', $sPassword), 0, str_repeat("\0", 16));
	}
}
