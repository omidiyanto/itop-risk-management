<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\AnalysisCopier;
use ItopRiskManagement\Service\Repo;

class SnapshotTest extends ItopTestCase
{
	/** @return array<string, int> rows per class */
	private static function Counts(int $iAnalysis): array
	{
		return array_map('count', AnalysisCopier::Dump($iAnalysis));
	}

	private static function EvaluatedAnalysis(): array
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 3]);
		$oRisk = self::RiskOn(self::Child($oRoot, 'IT room'));
		Repo::Update($oRisk, ['threat_rate' => 2, 'vulnerability_rate' => 3]);
		$oReco = self::Create('RiskRecommendation', ['analysis_id' => $oAnalysis->GetKey(), 'code' => 'S1', 'description' => 'Snapshot me']);
		self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco->GetKey(), 'risk_id' => $oRisk->GetKey()]);

		return [$oAnalysis, $oRoot, self::Reload($oRisk)];
	}

	public function testSnapshotIsAFrozenCopy(): void
	{
		[$oAnalysis, $oRoot, $oRisk] = self::EvaluatedAnalysis();
		$oSnapshot = AnalysisCopier::CreateSnapshot($oAnalysis, 'Before treatment');
		$oFrozen = Repo::Get('RiskAnalysis', $oSnapshot->Get('snapshot_id'));
		$this->assertSame('snapshot', $oFrozen->Get('analysis_type'));
		$aExpected = self::Counts((int)$oAnalysis->GetKey());
		$aExpected['RiskSnapshot'] = 0;
		$this->assertSame($aExpected, self::Counts((int)$oFrozen->GetKey()));

		$oFrozenRisk = Repo::FindOne('SELECT RiskInformationRisk WHERE analysis_id = :a AND amv_id = :amv AND max_risk = :m',
			['a' => $oFrozen->GetKey(), 'amv' => $oRisk->Get('amv_id'), 'm' => $oRisk->Get('max_risk')]);
		$this->assertNotNull($oFrozenRisk, 'evaluations are copied');
		$this->assertSame(1, $oFrozenRisk->Get('recommendations_list')->Count(), 'with the treatment plan');
		$this->assertRefused('RiskMgmt:Error:SnapshotReadOnly', fn() => Repo::Update($oFrozenRisk, ['threat_rate' => 4]));

		// The tree of the copy is a real iTop hierarchy
		$oFrozenRoot = Repo::FindOne('SELECT RiskInstance WHERE analysis_id = :a AND parent_id = 0', ['a' => $oFrozen->GetKey()]);
		$this->assertSame(Repo::Count('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $oAnalysis->GetKey()]),
			Repo::Count('SELECT i FROM RiskInstance AS i JOIN RiskInstance AS r ON i.parent_id BELOW r.id WHERE r.id = :r', ['r' => $oFrozenRoot->GetKey()]));
		$this->assertSame(3, (int)$oFrozenRoot->Get('confidentiality'));
	}

	public function testRestoreAndDuplicate(): void
	{
		[$oAnalysis, $oRoot, $oRisk] = self::EvaluatedAnalysis();
		$iMaxRisk = (int)$oRisk->Get('max_risk');
		$oSnapshot = AnalysisCopier::CreateSnapshot($oAnalysis, 'Baseline');
		$aBaseline = self::Counts((int)$oAnalysis->GetKey());

		Repo::Update($oRisk, ['vulnerability_rate' => 5]);
		self::Instantiate($oAnalysis, 'IT room');
		Repo::Update(self::Reload($oAnalysis), ['info_threshold_low' => 5, 'context_analysis' => 'Changed after the snapshot']);
		$this->assertNotSame($aBaseline, self::Counts((int)$oAnalysis->GetKey()));

		AnalysisCopier::Restore($oSnapshot);
		$this->assertSame($aBaseline, self::Counts((int)$oAnalysis->GetKey()));
		$oAnalysis = self::Reload($oAnalysis);
		$this->assertSame(8, (int)$oAnalysis->Get('info_threshold_low'));
		$this->assertSame('', (string)$oAnalysis->Get('context_analysis'));
		$this->assertSame('analysis', $oAnalysis->Get('analysis_type'));
		$oRestored = Repo::FindOne('SELECT RiskInformationRisk WHERE analysis_id = :a AND amv_id = :amv AND instance_id IN (SELECT RiskInstance WHERE parent_id = :p)',
			['a' => $oAnalysis->GetKey(), 'amv' => $oRisk->Get('amv_id'), 'p' => Repo::FindOne('SELECT RiskInstance WHERE analysis_id = :a AND parent_id = 0', ['a' => $oAnalysis->GetKey()])->GetKey()]);
		$this->assertSame($iMaxRisk, (int)$oRestored->Get('max_risk'));
		$this->assertNotNull(Repo::Get('RiskSnapshot', $oSnapshot->GetKey()), 'the snapshot is kept');

		// The restored analysis works as before: editing still recomputes
		Repo::Update($oRestored, ['vulnerability_rate' => 1]);
		$this->assertSame(intdiv($iMaxRisk, 3), (int)self::Reload($oRestored)->Get('max_risk'));

		$oCopy = AnalysisCopier::Duplicate(Repo::Get('RiskAnalysis', $oSnapshot->Get('snapshot_id')), 'Copy of the baseline');
		$this->assertSame('analysis', $oCopy->Get('analysis_type'));
		$this->assertSame($aBaseline['RiskInformationRisk'], Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a', ['a' => $oCopy->GetKey()]));

		// Deleting the snapshot deletes its frozen copy
		$iFrozen = (int)$oSnapshot->Get('snapshot_id');
		self::Reload($oSnapshot)->DBDelete();
		$this->assertNull(Repo::Get('RiskAnalysis', $iFrozen));
		$this->assertSame(0, Repo::Count('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $iFrozen]));
	}

	public function testOnlyAnalysesHaveSnapshots(): void
	{
		$oModel = Repo::FindOne("SELECT RiskAnalysis WHERE analysis_type = 'model'");
		$this->expectException(\InvalidArgumentException::class);
		AnalysisCopier::CreateSnapshot($oModel, 'no');
	}
}
