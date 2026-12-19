<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\Repo;

class InstanceTest extends ItopTestCase
{
	public function testCompositeObjectBuildsItsTreeAndRisks(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		$aChildren = Repo::Find('SELECT RiskInstance WHERE parent_id = :p', ['p' => $oRoot->GetKey()]);
		$this->assertCount(9, $aChildren);
		foreach ($aChildren as $oChild) {
			$this->assertSame('leaf', $oChild->Get('level'));
			$this->assertSame((int)$oRoot->GetKey(), (int)$oChild->Get('root_id'));
		}
		$aAnalysis = ['a' => $oAnalysis->GetKey()];
		$this->assertSame(10 * 5, Repo::Count('SELECT RiskInstanceConsequence WHERE analysis_id = :a', $aAnalysis), 'R, O, L, F, P per asset');
		$iExpected = 0;
		foreach ($aChildren as $oChild) {
			$iExpected += Repo::Count("SELECT RiskAMV WHERE asset_id = :as AND status = 'active'", ['as' => $oChild->Get('asset_id')]);
		}
		$this->assertGreaterThan(0, $iExpected);
		$this->assertSame($iExpected, Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a', $aAnalysis));
		$this->assertSame(0, Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a AND (max_risk != -1 OR current_level != \'none\')', $aAnalysis));
	}

	public function testOperationalRisksComeFromTheTagOfTheObject(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'Rights of the data subject');
		$oObject = Repo::Get('RiskObject', $oInstance->Get('object_id'));
		$iRolf = Repo::Count('SELECT lnkRiskRolfRiskToRiskRolfTag WHERE rolftag_id = :t', ['t' => $oObject->Get('rolftag_id')]);
		$this->assertGreaterThan(0, $iRolf);
		$aRisks = Repo::Find('SELECT RiskOperationalRisk WHERE instance_id = :i', ['i' => $oInstance->GetKey()]);
		$this->assertCount($iRolf, $aRisks);
		$this->assertSame(5, Repo::Count('SELECT RiskOperationalRiskImpact WHERE oprisk_id = :r', ['r' => $aRisks[0]->GetKey()]));
	}

	public function testImpactsAreInheritedAndRisksFollow(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 3, 'availability' => 2]);

		$oRoot = self::Reload($oRoot);
		$this->assertSame(3, (int)$oRoot->Get('confidentiality'));
		$this->assertFalse((bool)$oRoot->Get('confidentiality_inherited'));
		$this->assertSame(-1, (int)$oRoot->Get('integrity'));
		$oChild = self::Child($oRoot, 'IT room');
		$this->assertSame(3, (int)$oChild->Get('confidentiality'));
		$this->assertTrue((bool)$oChild->Get('confidentiality_inherited'));
		$this->assertSame(2, (int)$oChild->Get('availability'));

		$oRisk = self::RiskOn($oChild);
		Repo::Update($oRisk, ['threat_rate' => 2, 'vulnerability_rate' => 3]);
		$oRisk = self::Reload($oRisk);
		$this->assertSame(18, (int)$oRisk->Get('max_risk'), '3 × 2 × 3');
		$this->assertSame('medium', $oRisk->Get('current_level'));
		$this->assertFalse((bool)$oRisk->Get('threat_rate_auto'), 'a probability set on the risk no longer follows the threats assessment');

		// The component gets its own value: no longer inherited, its risks are recomputed
		Repo::Update(self::Consequence($oChild, 'O'), ['confidentiality' => 1]);
		$oChild = self::Reload($oChild);
		$this->assertSame(1, (int)$oChild->Get('confidentiality'));
		$this->assertFalse((bool)$oChild->Get('confidentiality_inherited'));
		$oRisk = self::Reload($oRisk);
		$this->assertSame(6, (int)$oRisk->Get('risk_confidentiality'), '1 × 2 × 3');
		$oThreat = Repo::Get('RiskThreat', $oRisk->Get('threat_id'));
		$aFlagged = [];
		foreach (['confidentiality', 'integrity', 'availability'] as $sCriterion) {
			if ($oThreat->Get($sCriterion)) {
				$aFlagged[] = (int)$oRisk->Get('risk_'.$sCriterion);
			}
		}
		$this->assertSame(max($aFlagged), (int)$oRisk->Get('max_risk'), 'highest risk over the criteria of the threat');
	}

	public function testThresholdChangeRefreshesLevels(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 3]);
		$oRisk = self::RiskOn(self::Child($oRoot, 'IT room'));
		Repo::Update($oRisk, ['threat_rate' => 2, 'vulnerability_rate' => 3]);
		Repo::Update(self::Reload($oAnalysis), ['info_threshold_low' => 20]);
		$this->assertSame('low', self::Reload($oRisk)->Get('current_level'));
	}

	public function testComponentsGoWithTheirParent(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		$oChild = self::Child($oRoot, 'IT room');
		$this->assertRefused('RiskMgmt:Error:DeleteComponent', fn() => $oChild->DBDelete());
		$this->assertRefused('RiskMgmt:Error:InstanceCompositionMove', fn() => Repo::Update(self::Reload($oChild), ['parent_id' => 0]));
		$this->assertRefused('RiskMgmt:Error:DeleteModelRisk', fn() => self::RiskOn($oChild)->DBDelete());

		$oRoot->DBDelete();
		$aAnalysis = ['a' => $oAnalysis->GetKey()];
		$this->assertSame(0, Repo::Count('SELECT RiskInstance WHERE analysis_id = :a', $aAnalysis));
		$this->assertSame(0, Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a', $aAnalysis));
		$this->assertSame(0, Repo::Count('SELECT RiskInstanceConsequence WHERE analysis_id = :a', $aAnalysis));
	}

	public function testConsequenceValuesMustBeInTheScale(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		$this->assertRefused('RiskMgmt:Error:OutOfScale', fn() => Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 9]));
	}
}
