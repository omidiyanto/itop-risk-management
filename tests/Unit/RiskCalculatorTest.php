<?php

namespace ItopRiskManagement\Tests\Unit;

use ItopRiskManagement\Service\RiskCalculator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** MONARC formulas (values checked against the MONARC sources). */
class RiskCalculatorTest extends TestCase
{
	public function testCriterionRiskIsTheProductOrNotSet(): void
	{
		$this->assertSame(24, RiskCalculator::CriterionRisk(3, 2, 4));
		$this->assertSame(0, RiskCalculator::CriterionRisk(0, 2, 4));
		$this->assertSame(-1, RiskCalculator::CriterionRisk(-1, 2, 4));
		$this->assertSame(-1, RiskCalculator::CriterionRisk(3, -1, 4));
		$this->assertSame(-1, RiskCalculator::CriterionRisk(3, 2, -1));
	}

	public function testInformationRiskUsesOnlyTheCriteriaOfTheThreat(): void
	{
		$aRisk = RiskCalculator::InformationRisk(['c' => 3, 'i' => 2, 'a' => 4], ['c' => true, 'i' => true, 'a' => false], 2, 3, 1);
		$this->assertSame(18, $aRisk['risk_c']);
		$this->assertSame(12, $aRisk['risk_i']);
		$this->assertSame(24, $aRisk['risk_a'], 'computed for display even when the threat does not affect it');
		$this->assertSame(3, $aRisk['impact']);
		$this->assertSame(18, $aRisk['max_risk']);
		$this->assertSame(12, $aRisk['targeted_risk'], 'max flagged impact × threat × (vulnerability − reduction)');
	}

	public function testInformationRiskNotEvaluated(): void
	{
		$aRisk = RiskCalculator::InformationRisk(['c' => 3, 'i' => -1, 'a' => -1], ['c' => true, 'i' => true, 'a' => true], -1, 3, 0);
		$this->assertSame(-1, $aRisk['max_risk']);
		$this->assertSame(-1, $aRisk['targeted_risk']);
		$this->assertSame(3, $aRisk['impact']);
	}

	public function testThreatWithoutCriteriaGivesNoRisk(): void
	{
		$aRisk = RiskCalculator::InformationRisk(['c' => 3, 'i' => 3, 'a' => 3], ['c' => false, 'i' => false, 'a' => false], 2, 2, 0);
		$this->assertSame(-1, $aRisk['impact']);
		$this->assertSame(-1, $aRisk['max_risk']);
		$this->assertSame(-1, $aRisk['targeted_risk']);
	}

	public function testOperationalRiskIsTheHighestProbabilityTimesImpact(): void
	{
		$this->assertSame(12, RiskCalculator::OperationalRisk(3, [2, -1, 4]));
		$this->assertSame(0, RiskCalculator::OperationalRisk(0, [2, 4]));
		$this->assertSame(-1, RiskCalculator::OperationalRisk(-1, [2, 4]));
		$this->assertSame(-1, RiskCalculator::OperationalRisk(3, [-1, -1]));
		$this->assertSame(-1, RiskCalculator::OperationalRisk(3, []));
	}

	#[DataProvider('Levels')]
	public function testLevel(int $iValue, string $sExpected): void
	{
		$this->assertSame($sExpected, RiskCalculator::Level($iValue, 8, 27));
	}

	public static function Levels(): array
	{
		return [[-1, 'none'], [0, 'low'], [8, 'low'], [9, 'medium'], [27, 'medium'], [28, 'high'], [80, 'high']];
	}

	public function testAssetImpactInheritsFromTheParentWhenNotEvaluated(): void
	{
		$this->assertSame(['value' => 3, 'inherited' => true], RiskCalculator::AssetImpact([-1, -1], 3));
		$this->assertSame(['value' => 2, 'inherited' => false], RiskCalculator::AssetImpact([2, -1, 1], 3));
		$this->assertSame(['value' => 0, 'inherited' => false], RiskCalculator::AssetImpact([0], 4));
		$this->assertSame(['value' => -1, 'inherited' => true], RiskCalculator::AssetImpact([], null));
	}

	public function testIsInScale(): void
	{
		$this->assertTrue(RiskCalculator::IsInScale(-1, 0, 4));
		$this->assertTrue(RiskCalculator::IsInScale(0, 0, 4));
		$this->assertTrue(RiskCalculator::IsInScale(4, 0, 4));
		$this->assertFalse(RiskCalculator::IsInScale(5, 0, 4));
		$this->assertFalse(RiskCalculator::IsInScale(-2, 0, 4));
	}

	#[DataProvider('ReassessmentDates')]
	public function testNextReassessmentDate(?string $sLast, ?string $sFrequency, ?string $sExpected): void
	{
		$this->assertSame($sExpected, RiskCalculator::NextReassessmentDate($sLast, $sFrequency));
	}

	public static function ReassessmentDates(): array
	{
		return [
			'monthly, end of month' => ['2026-01-31', 'monthly', '2026-02-28'],
			'quarterly' => ['2026-03-15', 'quarterly', '2026-06-15'],
			'semi-annually' => ['2026-08-31', 'semi_annually', '2027-02-28'],
			'annually, leap day' => ['2024-02-29', 'annually', '2025-02-28'],
			'no frequency: one year (MONARC)' => ['2026-05-10', null, '2027-05-10'],
			'on trigger: no date' => ['2026-05-10', 'on_trigger', null],
			'no review date' => [null, 'monthly', null],
		];
	}

	public function testCartographyCell(): void
	{
		$this->assertSame([3, 6], RiskCalculator::InformationCartographyCell(3, 18));
		$this->assertSame([3, 3], RiskCalculator::InformationCartographyCell(3, 10));
		$this->assertSame([0, 0], RiskCalculator::InformationCartographyCell(0, 0));
		$this->assertNull(RiskCalculator::InformationCartographyCell(-1, 5));
		$this->assertNull(RiskCalculator::InformationCartographyCell(3, -1));
	}

	public function testLikelihoodHeadersAreTheDistinctProducts(): void
	{
		$this->assertSame([0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 15, 16, 20], RiskCalculator::LikelihoodHeaders(0, 4, 0, 5));
	}
}
