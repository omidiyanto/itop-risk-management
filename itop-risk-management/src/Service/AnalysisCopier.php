<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use CMDBSource;
use DBObject;
use ItopRiskManagement\Hook\EventListener;
use MetaModel;

/**
 * Copies the content of an analysis: snapshots, restore, duplicate and import.
 * The copy is done in SQL on purpose: an analysis holds thousands of rows that are copied as they are, so the ORM
 * (events, recomputation, history of each row) would only make it minutes long.
 */
final class AnalysisCopier
{
	/** Analysis fields a restore keeps: they identify the analysis, not its state */
	private const RESTORE_KEEP = ['name', 'org_id', 'analysis_type', 'status', 'model_id', 'manager_id'];

	public static function CreateSnapshot(DBObject $oAnalysis, string $sComment): DBObject
	{
		if ($oAnalysis->Get('analysis_type') !== 'analysis') {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:SnapshotOfAnalysisOnly'));
		}

		return self::Locked(function () use ($oAnalysis, $sComment) {
			$oCopy = self::CopyAnalysis($oAnalysis, ['analysis_type' => 'snapshot', 'name' => $oAnalysis->Get('name').' ('.date('Y-m-d H:i').')']);

			return Context::Bulk(fn() => Repo::Create('RiskSnapshot', [
				'analysis_id' => $oAnalysis->GetKey(), 'snapshot_id' => $oCopy->GetKey(), 'comment' => $sComment, 'created_at' => date('Y-m-d H:i:s'),
			]));
		});
	}

	/** The analysis goes back to the state of the snapshot; its other snapshots are kept. */
	public static function Restore(DBObject $oSnapshot): DBObject
	{
		$oLive = Repo::Get('RiskAnalysis', $oSnapshot->Get('analysis_id'));
		$oFrozen = Repo::Get('RiskAnalysis', $oSnapshot->Get('snapshot_id'));
		if ($oLive === null || $oFrozen === null) {
			throw new \InvalidArgumentException('Snapshot #'.$oSnapshot->GetKey().' is incomplete');
		}
		self::Locked(function () use ($oLive, $oFrozen) {
			self::Clear((int)$oLive->GetKey());
			Context::Bulk(fn() => Repo::Update($oLive, array_diff_key(self::Fields($oFrozen), array_flip(self::RESTORE_KEEP))));
			self::Load(self::Dump((int)$oFrozen->GetKey()), (int)$oLive->GetKey());
		});

		return $oLive;
	}

	/** A snapshot can be duplicated into a new analysis, a model into a new model. */
	public static function Duplicate(DBObject $oAnalysis, string $sName): DBObject
	{
		$sType = $oAnalysis->Get('analysis_type') === 'snapshot' ? 'analysis' : $oAnalysis->Get('analysis_type');

		return self::Locked(fn() => self::CopyAnalysis($oAnalysis, ['name' => $sName, 'analysis_type' => $sType, 'status' => 'in_progress']));
	}

	/** Creates an analysis and its content from a dump (see Load), in one transaction. */
	public static function CreateFromDump(array $aFields, array $aDump, ?array &$aSkipped = null): DBObject
	{
		return self::Locked(function () use ($aFields, $aDump, &$aSkipped) {
			$oAnalysis = Context::Bulk(fn() => Repo::Create('RiskAnalysis', $aFields));
			self::Load($aDump, (int)$oAnalysis->GetKey(), $aSkipped);

			return $oAnalysis;
		});
	}

	private static function CopyAnalysis(DBObject $oSource, array $aOverrides): DBObject
	{
		$oCopy = Context::Bulk(fn() => Repo::Create('RiskAnalysis', array_merge(self::Fields($oSource), $aOverrides)));
		self::Load(self::Dump((int)$oSource->GetKey()), (int)$oCopy->GetKey());

		return $oCopy;
	}

	/** @return array<string, mixed> the values of the analysis that can be written */
	public static function Fields(DBObject $oAnalysis): array
	{
		$aValues = [];
		foreach (MetaModel::ListAttributeDefs('RiskAnalysis') as $sAttCode => $oAttDef) {
			if ($oAttDef->IsScalar() && $oAttDef->IsWritable()) {
				$aValues[$sAttCode] = $oAnalysis->Get($sAttCode);
			}
		}

		return $aValues;
	}

	/**
	 * The rows of the analysis content, snapshots excepted (they belong to the live analysis).
	 *
	 * @return array<string, array<int, array<string, ?string>>> class => id => column => value
	 */
	public static function Dump(int $iAnalysis): array
	{
		$aDump = [];
		foreach (self::Classes() as $sClass) {
			$aDump[$sClass] = [];
			if ($sClass === 'RiskSnapshot') {
				continue;
			}
			$sSql = 'SELECT * FROM `'.MetaModel::DBGetTable($sClass).'` WHERE '.self::Scope($sClass, $iAnalysis).' ORDER BY `id`';
			foreach (CMDBSource::QueryToArray($sSql, MYSQLI_ASSOC) as $aRow) {
				$aDump[$sClass][(int)$aRow['id']] = $aRow;
			}
		}

		return $aDump;
	}

	/**
	 * Inserts the rows of a dump into an analysis; references between them are renumbered.
	 * Columns must have been checked by the caller (Dump gives the table columns).
	 * With $aSkipped (imports), rows that refer to a missing row are skipped and listed instead of failing.
	 *
	 * @return array<string, array<int, int>> class => id in the dump => new id
	 */
	public static function Load(array $aDump, int $iTarget, ?array &$aSkipped = null): array
	{
		$aMap = [];
		foreach (self::Classes() as $sClass) {
			$aRows = $aDump[$sClass] ?? [];
			if ($sClass === 'RiskInstance') {
				$aTree = self::InTreeOrder($aRows);
				foreach (array_diff_key($aRows, $aTree) as $iOrphan => $aRow) {
					self::Broken($aSkipped, "RiskInstance #$iOrphan: not attached to the tree of the analysis");
				}
				$aRows = $aTree;
			}
			$sTable = MetaModel::DBGetTable($sClass);
			$aMap[$sClass] = [];
			foreach ($aRows as $iOld => $aRow) {
				unset($aRow['id']);
				if (MetaModel::GetAttributeDef($sClass, 'analysis_id')->IsExternalKey()) {
					$aRow['analysis_id'] = $iTarget;
				}
				foreach (self::References($sClass) as $sColumn => [$sTarget, $bNullable]) {
					$iRef = (int)($aRow[$sColumn] ?? 0);
					if ($iRef === 0) {
						continue;
					}
					if (!isset($aMap[$sTarget][$iRef]) && !$bNullable) {
						self::Broken($aSkipped, "$sClass #$iOld: $sColumn refers to a missing $sTarget (#$iRef)");
						continue 2;
					}
					$aRow[$sColumn] = $aMap[$sTarget][$iRef] ?? 0;
				}
				$aValues = array_map(fn($value) => $value === null ? 'NULL' : CMDBSource::Quote($value, true), $aRow);
				CMDBSource::Query("INSERT INTO `$sTable` (`".implode('`, `', array_keys($aRow)).'`) VALUES ('.implode(', ', $aValues).')');
				$aMap[$sClass][$iOld] = (int)CMDBSource::GetInsertId();
			}
		}

		return $aMap;
	}

	private static function Broken(?array &$aSkipped, string $sMessage): void
	{
		if ($aSkipped === null) {
			throw new \UnexpectedValueException($sMessage);
		}
		$aSkipped[] = $sMessage;
	}

	/** Removes the content of an analysis (its snapshots are kept). */
	public static function Clear(int $iAnalysis): void
	{
		foreach (array_reverse(self::Classes()) as $sClass) {
			if ($sClass !== 'RiskSnapshot') {
				CMDBSource::Query('DELETE FROM `'.MetaModel::DBGetTable($sClass).'` WHERE '.self::Scope($sClass, $iAnalysis));
			}
		}
	}

	/** SQL condition on the rows of the analysis (links get their analysis from the object they link) */
	private static function Scope(string $sClass, int $iAnalysis): string
	{
		$oAttDef = MetaModel::GetAttributeDef($sClass, 'analysis_id');
		if ($oAttDef->IsExternalKey()) {
			return '`analysis_id` = '.$iAnalysis;
		}
		$oKey = MetaModel::GetAttributeDef($sClass, $oAttDef->GetKeyAttCode());
		$sTarget = $oKey->GetTargetClass();

		return '`'.$oKey->GetSQLExpressions()[''].'` IN (SELECT `id` FROM `'.MetaModel::DBGetTable($sTarget).'` WHERE '.self::Scope($sTarget, $iAnalysis).')';
	}

	/** @return string[] the analysis classes, each one after the classes it refers to */
	public static function Classes(): array
	{
		static $aOrdered = null;
		if ($aOrdered === null) {
			$aOrdered = [];
			$aPending = EventListener::ANALYSIS_CLASSES;
			while ($aPending !== []) {
				foreach ($aPending as $iIndex => $sClass) {
					$aTargets = array_column(self::References($sClass), 0);
					if (array_diff($aTargets, [$sClass], $aOrdered) === []) {
						$aOrdered[] = $sClass;
						unset($aPending[$iIndex]);
						continue 2;
					}
				}
				throw new \LogicException('Circular references between '.implode(', ', $aPending));
			}
		}

		return $aOrdered;
	}

	/** @return array<string, array{0: string, 1: bool}> column => [analysis class it refers to, nullable] */
	public static function References(string $sClass): array
	{
		$aReferences = [];
		foreach (MetaModel::ListAttributeDefs($sClass) as $sAttCode => $oAttDef) {
			if ($oAttDef->IsExternalKey() && $sAttCode !== 'analysis_id' && in_array($oAttDef->GetTargetClass(), EventListener::ANALYSIS_CLASSES, true)) {
				$aReferences[$oAttDef->GetSQLExpressions()['']] = [$oAttDef->GetTargetClass(), $oAttDef->IsNullAllowed()];
			}
		}

		return $aReferences;
	}

	/**
	 * Assets in tree order (parents first), numbered for the nested set of iTop after the trees already stored:
	 * each analysis is a set of trees, so the copies can be appended. Assets out of the tree are left out.
	 */
	private static function InTreeOrder(array $aRows): array
	{
		$aChildren = [];
		foreach ($aRows as $iId => $aRow) {
			$aChildren[(int)$aRow['parent_id']][] = $iId;
		}
		$oAttDef = MetaModel::GetAttributeDef('RiskInstance', 'parent_id');
		[$sLeft, $sRight] = [$oAttDef->GetSQLLeft(), $oAttDef->GetSQLRight()];
		$iNext = 1 + (int)CMDBSource::QueryToScalar("SELECT MAX(`$sRight`) FROM `".MetaModel::DBGetTable('RiskInstance').'`');
		$aOrdered = [];
		$fVisit = function (int $iParent) use (&$fVisit, $aChildren, &$aRows, &$aOrdered, &$iNext, $sLeft, $sRight): void {
			foreach ($aChildren[$iParent] ?? [] as $iId) {
				$aOrdered[$iId] = null;
				$aRows[$iId][$sLeft] = $iNext++;
				$fVisit($iId);
				$aRows[$iId][$sRight] = $iNext++;
				$aOrdered[$iId] = $aRows[$iId];
			}
		};
		$fVisit(0);

		return $aOrdered;
	}

	/** One copy at a time (the nested set numbering is shared), all or nothing. */
	private static function Locked(callable $fWork)
	{
		$oMutex = new \iTopMutex('riskmgmt-copy');
		$oMutex->Lock();
		CMDBSource::Query('START TRANSACTION');
		try {
			$result = $fWork();
			CMDBSource::Query('COMMIT');

			return $result;
		} catch (\Throwable $e) {
			CMDBSource::Query('ROLLBACK');
			throw $e;
		} finally {
			$oMutex->Unlock();
		}
	}
}
