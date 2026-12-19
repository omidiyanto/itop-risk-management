<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * MONARC risk formulas. Pure functions, no iTop dependency: -1 always means "not evaluated".
 */
final class RiskCalculator
{
	public const NOT_SET = -1;

	/** Information risk for one criterion: impact × threat × vulnerability. */
	public static function CriterionRisk(int $iImpact, int $iThreatRate, int $iVulnerabilityRate): int
	{
		if ($iImpact === -1 || $iThreatRate === -1 || $iVulnerabilityRate === -1) {
			return -1;
		}

		return $iImpact * $iThreatRate * $iVulnerabilityRate;
	}

	/**
	 * Values of an information risk (MONARC instance risk).
	 *
	 * @param array{c:int,i:int,a:int} $aImpacts C/I/A impacts of the asset
	 * @param array{c:bool,i:bool,a:bool} $aCriteria criteria affected by the threat
	 *
	 * @return array{risk_c:int,risk_i:int,risk_a:int,impact:int,max_risk:int,targeted_risk:int}
	 */
	public static function InformationRisk(array $aImpacts, array $aCriteria, int $iThreatRate, int $iVulnerabilityRate, int $iReduction): array
	{
		$aResult = [];
		$aFlaggedRisks = [];
		$aFlaggedImpacts = [];
		foreach (['c', 'i', 'a'] as $sCriterion) {
			$iRisk = self::CriterionRisk((int)$aImpacts[$sCriterion], $iThreatRate, $iVulnerabilityRate);
			$aResult['risk_'.$sCriterion] = $iRisk;
			if (!empty($aCriteria[$sCriterion])) {
				$aFlaggedRisks[] = $iRisk;
				$aFlaggedImpacts[] = (int)$aImpacts[$sCriterion];
			}
		}
		$aResult['impact'] = $aFlaggedImpacts === [] ? -1 : max($aFlaggedImpacts);
		$aResult['max_risk'] = $aFlaggedRisks === [] ? -1 : max($aFlaggedRisks);
		$aResult['targeted_risk'] = self::TargetedRisk($aFlaggedImpacts, $iThreatRate, $iVulnerabilityRate, $iReduction);

		return $aResult;
	}

	/** Residual risk once the vulnerability is reduced by the planned treatment. */
	public static function TargetedRisk(array $aImpacts, int $iThreatRate, int $iVulnerabilityRate, int $iReduction): int
	{
		if ($aImpacts === [] || max($aImpacts) === -1 || $iThreatRate === -1 || $iVulnerabilityRate === -1) {
			return -1;
		}

		return max($aImpacts) * $iThreatRate * ($iVulnerabilityRate - $iReduction);
	}

	/**
	 * Operational risk: highest probability × impact over the visible impact types.
	 *
	 * @param int[] $aImpactValues impact value per visible impact type (-1 = not evaluated)
	 */
	public static function OperationalRisk(int $iProbability, array $aImpactValues): int
	{
		$iMax = -1;
		if ($iProbability === -1) {
			return $iMax;
		}
		foreach ($aImpactValues as $iValue) {
			if ($iValue > -1 && $iProbability * $iValue > $iMax) {
				$iMax = $iProbability * $iValue;
			}
		}

		return $iMax;
	}

	/**
	 * Level of a risk value against the analysis thresholds: none, low, medium or high.
	 */
	public static function Level(int $iValue, int $iThresholdLow, int $iThresholdHigh): string
	{
		if ($iValue === -1) {
			return 'none';
		}
		if ($iValue <= $iThresholdLow) {
			return 'low';
		}

		return $iValue <= $iThresholdHigh ? 'medium' : 'high';
	}

	/**
	 * Impact of an asset for one criterion from its consequences (MONARC Instance::updateImpactBasedOnConsequences).
	 *
	 * @param int[] $aConsequenceValues values of the visible consequences
	 *
	 * @return array{value:int,inherited:bool} inherited when no consequence is evaluated (then the parent value applies)
	 */
	public static function AssetImpact(array $aConsequenceValues, ?int $iParentValue): array
	{
		$iMax = -1;
		foreach ($aConsequenceValues as $iValue) {
			$iMax = max($iMax, (int)$iValue);
		}
		if ($iMax !== -1) {
			return ['value' => $iMax, 'inherited' => false];
		}

		return ['value' => $iParentValue ?? -1, 'inherited' => true];
	}

	/** Value is -1 or inside [min, max]. */
	public static function IsInScale(int $iValue, int $iMin, int $iMax): bool
	{
		return $iValue === -1 || ($iValue >= $iMin && $iValue <= $iMax);
	}

	/** Default next reassessment date: last review date + review frequency (1 year when no frequency, as MONARC). */
	public static function NextReassessmentDate(?string $sLastReviewDate, ?string $sFrequency): ?string
	{
		if ($sLastReviewDate === null || $sLastReviewDate === '') {
			return null;
		}
		$aMonths = ['monthly' => 1, 'quarterly' => 3, 'semi_annually' => 6, 'annually' => 12];
		if ($sFrequency === 'on_trigger') {
			return null;
		}
		$iMonths = $aMonths[$sFrequency] ?? 12;
		$oDate = new \DateTimeImmutable($sLastReviewDate);
		// Same day in the target month, or its last day (31 January + 1 month = 28/29 February)
		$oMonth = $oDate->modify('first day of this month')->modify("+$iMonths months");

		return $oMonth->setDate((int)$oMonth->format('Y'), (int)$oMonth->format('n'), min((int)$oDate->format('j'), (int)$oMonth->format('t')))->format('Y-m-d');
	}

	/**
	 * Cartography cell of an information risk (MONARC AnrCartoRiskService): row = impact, column = round(risk / impact).
	 *
	 * @return array{0:int,1:int}|null null when the risk cannot be placed
	 */
	public static function InformationCartographyCell(int $iImpact, int $iRisk): ?array
	{
		if ($iImpact < 0 || $iRisk < 0) {
			return null;
		}

		return [$iImpact, $iImpact > 0 ? (int)round($iRisk / $iImpact) : 0];
	}

	/** Column headers of the information risk cartography: every distinct threat × vulnerability product. */
	public static function LikelihoodHeaders(int $iThreatMin, int $iThreatMax, int $iVulnMin, int $iVulnMax): array
	{
		$aHeaders = [];
		for ($iThreat = $iThreatMin; $iThreat <= $iThreatMax; $iThreat++) {
			for ($iVuln = $iVulnMin; $iVuln <= $iVulnMax; $iVuln++) {
				$aHeaders[$iThreat * $iVuln] = true;
			}
		}
		$aHeaders = array_keys($aHeaders);
		sort($aHeaders);

		return $aHeaders;
	}
}
