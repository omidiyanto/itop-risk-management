<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * Statement of applicability: one row per control of every referential selected for the analysis.
 */
class SoaService
{
	public static function AddReferential(int $iAnalysisId, int $iReferentialId): int
	{
		$aExisting = [];
		foreach (Repo::Find('SELECT RiskSoa WHERE analysis_id = :a', ['a' => $iAnalysisId]) as $oSoa) {
			$aExisting[(int)$oSoa->Get('measure_id')] = true;
		}
		$iCreated = 0;
		foreach (Repo::Find('SELECT RiskMeasure WHERE referential_id = :r', ['r' => $iReferentialId]) as $oMeasure) {
			if (!isset($aExisting[(int)$oMeasure->GetKey()])) {
				Repo::Create('RiskSoa', ['analysis_id' => $iAnalysisId, 'measure_id' => $oMeasure->GetKey()]);
				$iCreated++;
			}
		}

		return $iCreated;
	}

	public static function RemoveReferential(int $iAnalysisId, int $iReferentialId): void
	{
		foreach (Repo::Find('SELECT RiskSoa WHERE analysis_id = :a AND referential_id = :r', ['a' => $iAnalysisId, 'r' => $iReferentialId]) as $oSoa) {
			$oSoa->DBDelete();
		}
	}

	/** New control in a referential: add it to the SoA of the analyses using the referential. */
	public static function AddMeasure(\DBObject $oMeasure): void
	{
		foreach (Repo::Find('SELECT lnkRiskAnalysisToRiskReferential WHERE referential_id = :r', ['r' => $oMeasure->Get('referential_id')]) as $oLink) {
			if (Repo::Count('SELECT RiskSoa WHERE analysis_id = :a AND measure_id = :m', ['a' => $oLink->Get('analysis_id'), 'm' => $oMeasure->GetKey()]) === 0) {
				Repo::Create('RiskSoa', ['analysis_id' => $oLink->Get('analysis_id'), 'measure_id' => $oMeasure->GetKey()]);
			}
		}
	}

	/**
	 * Risks of the analysis related to each control (through the information and operational risk models), as in the
	 * MONARC "risks by control" view.
	 *
	 * @return array<int, array{info: \DBObject[], op: \DBObject[]}> measure id => risks
	 */
	public static function RisksByMeasure(int $iAnalysisId, array $aMeasureIds): array
	{
		$aResult = [];
		if ($aMeasureIds === []) {
			return $aResult;
		}
		$aAmvMeasures = [];
		foreach (Repo::Find('SELECT lnkRiskMeasureToRiskAMV WHERE measure_id IN (:m)', ['m' => $aMeasureIds]) as $oLink) {
			$aAmvMeasures[(int)$oLink->Get('amv_id')][] = (int)$oLink->Get('measure_id');
		}
		$aRolfMeasures = [];
		foreach (Repo::Find('SELECT lnkRiskMeasureToRiskRolfRisk WHERE measure_id IN (:m)', ['m' => $aMeasureIds]) as $oLink) {
			$aRolfMeasures[(int)$oLink->Get('rolfrisk_id')][] = (int)$oLink->Get('measure_id');
		}
		if ($aAmvMeasures !== []) {
			foreach (Repo::Find('SELECT RiskInformationRisk WHERE analysis_id = :a AND amv_id IN (:amv)', ['a' => $iAnalysisId, 'amv' => array_keys($aAmvMeasures)]) as $oRisk) {
				foreach ($aAmvMeasures[(int)$oRisk->Get('amv_id')] as $iMeasure) {
					$aResult[$iMeasure]['info'][] = $oRisk;
				}
			}
		}
		if ($aRolfMeasures !== []) {
			foreach (Repo::Find('SELECT RiskOperationalRisk WHERE analysis_id = :a AND rolfrisk_id IN (:r)', ['a' => $iAnalysisId, 'r' => array_keys($aRolfMeasures)]) as $oRisk) {
				foreach ($aRolfMeasures[(int)$oRisk->Get('rolfrisk_id')] as $iMeasure) {
					$aResult[$iMeasure]['op'][] = $oRisk;
				}
			}
		}

		return $aResult;
	}
}
