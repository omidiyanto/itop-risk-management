<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use DBObject;
use DBObjectSearch;
use DBObjectSet;
use MetaModel;

/**
 * Data access shortcuts for the services. Internal computations read with AllowAllData: the user action that
 * triggered them was already authorized, and derived values must never be computed from a partial view.
 */
final class Repo
{
	/** @return DBObject[] */
	public static function Find(string $sOql, array $aParams = [], array $aOrderBy = []): array
	{
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData($sOql), $aOrderBy, $aParams);
		$aResult = [];
		while ($oObject = $oSet->Fetch()) {
			$aResult[] = $oObject;
		}

		return $aResult;
	}

	public static function FindOne(string $sOql, array $aParams = []): ?DBObject
	{
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData($sOql), [], $aParams);
		$oSet->SetLimit(1);

		return $oSet->Fetch();
	}

	public static function Count(string $sOql, array $aParams = []): int
	{
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL_AllData($sOql), [], $aParams);

		return $oSet->Count();
	}

	public static function Get(string $sClass, $iId): ?DBObject
	{
		if (empty($iId) || (int)$iId <= 0) {
			return null;
		}

		return MetaModel::GetObject($sClass, $iId, false, true);
	}

	/** Creates and inserts an object. */
	public static function Create(string $sClass, array $aValues): DBObject
	{
		$oObject = MetaModel::NewObject($sClass, $aValues);
		$oObject->DBInsertNoReload();

		return $oObject;
	}

	/** Sets values and saves when something changed. */
	public static function Update(DBObject $oObject, array $aValues): void
	{
		foreach ($aValues as $sAttCode => $value) {
			$oObject->Set($sAttCode, $value);
		}
		if (count($oObject->ListChanges()) > 0) {
			$oObject->DBUpdate();
		}
	}

	/** Analysis id of a per-analysis object (direct key or through the first referenced per-analysis object). */
	public static function AnalysisIdOf(DBObject $oObject): int
	{
		$sClass = get_class($oObject);
		if (MetaModel::IsValidAttCode($sClass, 'analysis_id')) {
			$oAttDef = MetaModel::GetAttributeDef($sClass, 'analysis_id');
			if ($oAttDef->IsExternalKey()) {
				return (int)$oObject->Get('analysis_id');
			}
			// External field: follow the key it comes from (the value is not loaded on new objects)
			$oKey = MetaModel::GetAttributeDef($sClass, $oAttDef->GetKeyAttCode());
			$oTarget = self::Get($oKey->GetTargetClass(), $oObject->Get($oKey->GetCode()));

			return $oTarget === null ? 0 : self::AnalysisIdOf($oTarget);
		}

		return 0;
	}

	public static function Int(DBObject $oObject, string $sAttCode): int
	{
		return (int)$oObject->Get($sAttCode);
	}
}
