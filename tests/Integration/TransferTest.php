<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\AnalysisCopier;
use ItopRiskManagement\Service\AnalysisTransfer;
use ItopRiskManagement\Service\Repo;

class TransferTest extends ItopTestCase
{
	private static function Counts(int $iAnalysis): array
	{
		$aCounts = array_map('count', AnalysisCopier::Dump($iAnalysis));
		unset($aCounts['RiskSnapshot']);

		return $aCounts;
	}

	public function testExportImportRoundTrip(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 2]);
		$oRisk = self::RiskOn(self::Child($oRoot, 'IT room'));
		Repo::Update($oRisk, ['threat_rate' => 3, 'vulnerability_rate' => 2, 'existing_controls' => "Badge\nCCTV é"]);
		$oReco = self::Create('RiskRecommendation', ['analysis_id' => $oAnalysis->GetKey(), 'code' => 'T1', 'description' => 'Transfer']);
		self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco->GetKey(), 'risk_id' => $oRisk->GetKey()]);

		$sFile = AnalysisTransfer::Export(self::Reload($oAnalysis));
		$this->assertStringStartsWith('{', $sFile);
		[$oImported, $aWarnings] = AnalysisTransfer::Import($sFile, '', static::$iOrgId, 'Imported copy');
		$this->assertSame([], $aWarnings);
		$this->assertSame('Imported copy', $oImported->Get('name'));
		$this->assertSame(self::Counts((int)$oAnalysis->GetKey()), self::Counts((int)$oImported->GetKey()));
		$oCopy = Repo::FindOne('SELECT RiskInformationRisk WHERE analysis_id = :a AND existing_controls = :c', ['a' => $oImported->GetKey(), 'c' => "Badge\nCCTV é"]);
		$this->assertSame(12, (int)$oCopy->Get('max_risk'), '2 × 3 × 2: the inherited impact is kept');
		$this->assertSame(1, $oCopy->Get('recommendations_list')->Count());

		// Imported analyses are live: editing recomputes
		Repo::Update($oCopy, ['vulnerability_rate' => 1]);
		$this->assertSame(6, (int)self::Reload($oCopy)->Get('max_risk'));
	}

	public function testEncryptedFiles(): void
	{
		$oAnalysis = self::NewAnalysis();
		self::Instantiate($oAnalysis, 'IT room');
		$sFile = AnalysisTransfer::Export($oAnalysis, 'S3cret!');
		$this->assertStringStartsWith('RMENC1:', $sFile);
		$this->assertStringNotContainsString('IT room', $sFile);
		[$oImported] = AnalysisTransfer::Import($sFile, 'S3cret!', static::$iOrgId);
		$this->assertSame(1, Repo::Count('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $oImported->GetKey()]));

		$this->expectException(\InvalidArgumentException::class);
		AnalysisTransfer::Import($sFile, 'wrong', static::$iOrgId);
	}

	public function testMissingItemsAndTamperedValues(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oRisk = self::RiskOn(self::Instantiate($oAnalysis, 'IT room'));
		$oSource = Repo::FindOne('SELECT RiskSource');
		Repo::Update($oRisk, ['risk_source_id' => $oSource->GetKey()]);
		$oPerson = self::Create('Person', ['name' => 'Member', 'first_name' => 'Team', 'org_id' => static::$iOrgId, 'email' => 'member-'.uniqid().'@example.org']);
		self::Create('lnkRiskAnalysisToPerson', ['analysis_id' => $oAnalysis->GetKey(), 'person_id' => $oPerson->GetKey()]);

		$aFile = json_decode(AnalysisTransfer::Export($oAnalysis), true);
		$sNewSource = 'TST source '.uniqid();
		$aFile['objects']['RiskSource'][$oSource->GetKey()]['name'] = $sNewSource;
		$aFile['objects']['Person'][$oPerson->GetKey()]['email'] = 'nobody-'.uniqid().'@example.org';
		$aFile['rows']['RiskInformationRisk'][$oRisk->GetKey()]['kind_of_measure'] = "x'); DROP TABLE riskmgmt_analysis; --";
		$aFile['rows']['RiskInformationRisk'][$oRisk->GetKey()]['existing_controls'] = ['not', 'a', 'string'];
		$aFile['rows']['NotAClass'] = [1 => ['id' => 1]];

		[$oImported, $aWarnings] = AnalysisTransfer::Import(json_encode($aFile), '', static::$iOrgId);
		try {
			$this->assertCount(3, $aWarnings, implode("\n", $aWarnings));
			$oCreated = Repo::FindOne('SELECT RiskSource WHERE name = :n', ['n' => $sNewSource]);
			$this->assertNotNull($oCreated, 'a missing knowledge base item is created');
			$oCopy = Repo::FindOne('SELECT RiskInformationRisk WHERE analysis_id = :a AND amv_id = :amv', ['a' => $oImported->GetKey(), 'amv' => $oRisk->Get('amv_id')]);
			$this->assertSame((int)$oCreated->GetKey(), (int)$oCopy->Get('risk_source_id'));
			$this->assertSame('not_treated', $oCopy->Get('kind_of_measure'), 'invalid values fall back to the default');
			$this->assertSame(0, Repo::Count('SELECT lnkRiskAnalysisToPerson WHERE analysis_id = :a', ['a' => $oImported->GetKey()]), 'unknown people are left out');
		} finally {
			$oImported->DBDelete();
			if (isset($oCreated)) {
				$oCreated->DBDelete();
			}
		}
	}

	public function testRejectsOtherFiles(): void
	{
		$this->expectException(\InvalidArgumentException::class);
		AnalysisTransfer::Import('{"format": "something else"}', '', static::$iOrgId);
	}
}
