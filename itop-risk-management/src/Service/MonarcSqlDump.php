<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * Reads the rows of a MONARC "monarc_common" mysqldump (INSERT INTO `table` VALUES (...),(...);).
 * The dump is parsed, never executed.
 */
final class MonarcSqlDump
{
	/** Column order of the tables used by the importer (MONARC schema, MonarcAppFO db-bootstrap). */
	public const COLUMNS = [
		'themes' => ['id', 'anr_id', 'label1', 'label2', 'label3', 'label4'],
		'threats' => ['uuid', 'anr_id', 'theme_id', 'mode', 'code', 'label1', 'label2', 'label3', 'label4', 'description1', 'description2', 'description3', 'description4', 'c', 'i', 'a', 'status', 'trend', 'comment', 'qualification'],
		'vulnerabilities' => ['uuid', 'anr_id', 'mode', 'code', 'label1', 'label2', 'label3', 'label4', 'description1', 'description2', 'description3', 'description4', 'status'],
		'assets' => ['uuid', 'anr_id', 'mode', 'type', 'code', 'label1', 'label2', 'label3', 'label4', 'description1', 'description2', 'description3', 'description4', 'status'],
		'amvs' => ['uuid', 'vulnerability_id', 'threat_id', 'asset_id', 'anr_id', 'position', 'status'],
		'referentials' => ['uuid', 'label1', 'label2', 'label3', 'label4'],
		'soacategory' => ['id', 'label1', 'label2', 'label3', 'label4', 'status', 'referential_uuid'],
		'measures' => ['uuid', 'soacategory_id', 'referential_uuid', 'code', 'label1', 'label2', 'label3', 'label4', 'status'],
		'measures_amvs' => ['id', 'measure_id', 'creator', 'created_at', 'updater', 'updated_at', 'amv_id'],
		'measures_measures' => ['child_id', 'father_id'],
		'rolf_tags' => ['id', 'anr_id', 'code', 'label1', 'label2', 'label3', 'label4'],
		'rolf_risks' => ['id', 'anr_id', 'code', 'label1', 'label2', 'label3', 'label4', 'description1', 'description2', 'description3', 'description4'],
		'rolf_risks_tags' => ['id', 'rolf_risk_id', 'rolf_tag_id'],
		'objects_categories' => ['id', 'anr_id', 'root_id', 'parent_id', 'label1', 'label2', 'label3', 'label4', 'position'],
		'objects' => ['uuid', 'asset_id', 'object_category_id', 'rolf_tag_id', 'mode', 'scope', 'name1', 'name2', 'name3', 'name4', 'label1', 'label2', 'label3', 'label4', 'disponibility', 'position'],
		'objects_objects' => ['id', 'child_id', 'father_id', 'anr_id', 'creator', 'created_at', 'updater', 'updated_at', 'position'],
		'questions' => ['id', 'label1', 'label2', 'label3', 'label4', 'position', 'type', 'multichoice'],
		'questions_choices' => ['id', 'question_id', 'label1', 'label2', 'label3', 'label4', 'position'],
		'guides' => ['id', 'anr_id', 'type', 'description1', 'description2', 'description3', 'description4', 'is_with_items'],
		'guides_items' => ['id', 'anr_id', 'guide_id', 'description1', 'description2', 'description3', 'description4', 'position'],
		'anrs' => ['id', 'label1', 'label2', 'label3', 'label4', 'description1', 'description2', 'description3', 'description4', 'seuil1', 'seuil2', 'seuil_rolf1', 'seuil_rolf2'],
		'models' => ['id', 'anr_id', 'label1', 'label2', 'label3', 'label4', 'description1', 'description2', 'description3', 'description4', 'status', 'is_scales_updatable', 'is_default', 'is_deleted', 'is_generic', 'is_regulator', 'show_rolf_brut'],
		'scales' => ['id', 'anr_id', 'type', 'min', 'max'],
		'scales_impact_types' => ['id', 'anr_id', 'scale_id', 'type', 'label1', 'is_sys', 'is_hidden', 'position', 'creator', 'created_at', 'updater', 'updated_at', 'label2', 'label3', 'label4'],
		'scales_comments' => ['id', 'anr_id', 'scale_id', 'scale_type_impact_id', 'val', 'comment1', 'comment2', 'comment3', 'comment4'],
	];

	private const TOKEN = "/\\(|\\)|'(?:[^'\\\\]|\\\\.)*'|[^,()'\\s]+/s";
	private const ESCAPES = ['\\0' => "\0", "\\'" => "'", '\\"' => '"', '\\b' => "\x08", '\\n' => "\n", '\\r' => "\r", '\\t' => "\t", '\\Z' => "\x1a", '\\\\' => '\\'];

	/**
	 * @param string[] $aTables tables to read
	 *
	 * @return array<string, array<int, array<string, ?string>>> rows by table, as column => value (null for SQL NULL)
	 */
	public static function Read(string $sFile, array $aTables): array
	{
		$sDump = file_get_contents($sFile);
		if ($sDump === false) {
			throw new \RuntimeException("Cannot read $sFile");
		}

		return self::Parse($sDump, $aTables);
	}

	public static function Parse(string $sDump, array $aTables): array
	{
		$aResult = array_fill_keys($aTables, []);
		$iOffset = 0;
		while (preg_match('/^INSERT INTO `(\w+)` VALUES /m', $sDump, $aMatch, PREG_OFFSET_CAPTURE, $iOffset)) {
			$sTable = $aMatch[1][0];
			$iStart = $aMatch[0][1] + strlen($aMatch[0][0]);
			$iEnd = self::FindStatementEnd($sDump, $iStart);
			$iOffset = $iEnd + 1;
			if (!isset($aResult[$sTable])) {
				continue;
			}
			if (!isset(self::COLUMNS[$sTable])) {
				throw new \InvalidArgumentException("Unknown MONARC table $sTable");
			}
			$aColumns = self::COLUMNS[$sTable];
			foreach (self::ParseTuples(substr($sDump, $iStart, $iEnd - $iStart)) as $aValues) {
				// Only the leading columns are listed when the trailing ones are not used
				$aResult[$sTable][] = array_combine($aColumns, array_slice(array_pad($aValues, count($aColumns), null), 0, count($aColumns)));
			}
		}

		return $aResult;
	}

	/** Position of the ";" ending the statement (outside of quoted strings). */
	private static function FindStatementEnd(string $sDump, int $iStart): int
	{
		$iLength = strlen($sDump);
		$bInString = false;
		for ($i = $iStart; $i < $iLength; $i++) {
			$c = $sDump[$i];
			if ($bInString) {
				if ($c === '\\') {
					$i++;
				} elseif ($c === "'") {
					$bInString = false;
				}
			} elseif ($c === "'") {
				$bInString = true;
			} elseif ($c === ';') {
				return $i;
			}
		}
		throw new \RuntimeException('Unterminated INSERT statement in the MONARC dump');
	}

	/** @return array<int, array<int, ?string>> */
	public static function ParseTuples(string $sValues): array
	{
		preg_match_all(self::TOKEN, $sValues, $aTokens);
		$aRows = [];
		$aRow = null;
		foreach ($aTokens[0] as $sToken) {
			if ($sToken === '(') {
				$aRow = [];
			} elseif ($sToken === ')') {
				$aRows[] = $aRow;
				$aRow = null;
			} elseif ($aRow !== null) {
				if ($sToken[0] === "'") {
					$aRow[] = strtr(substr($sToken, 1, -1), self::ESCAPES);
				} else {
					$aRow[] = strtoupper($sToken) === 'NULL' ? null : $sToken;
				}
			}
		}

		return $aRows;
	}
}
