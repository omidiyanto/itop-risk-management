<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\Repo;

/** Changes of the knowledge base reach the analyses, as in MONARC. */
class KnowledgeBaseSyncTest extends ItopTestCase
{
	public function testNewRiskModelReachesTheAssets(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'IT room');
		$iBefore = Repo::Count('SELECT RiskInformationRisk WHERE instance_id = :i', ['i' => $oInstance->GetKey()]);
		$oVulnerability = self::Create('RiskVulnerability', ['code' => 'TST-'.uniqid(), 'name' => 'Test vulnerability']);
		$oAmv = self::Create('RiskAMV', [
			'asset_id' => $oInstance->Get('asset_id'), 'threat_id' => Repo::FindOne("SELECT RiskThreat WHERE code = 'ME16'")->GetKey(),
			'vulnerability_id' => $oVulnerability->GetKey(),
		]);
		$this->assertSame($iBefore + 1, Repo::Count('SELECT RiskInformationRisk WHERE instance_id = :i', ['i' => $oInstance->GetKey()]));

		$oAmv->DBDelete();
		$this->assertSame($iBefore, Repo::Count('SELECT RiskInformationRisk WHERE instance_id = :i', ['i' => $oInstance->GetKey()]), 'its risks go with it');
		$oVulnerability->DBDelete();
	}

	public function testCompositionAndTagChangesReachTheAssets(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oItRoom = Repo::FindOne("SELECT RiskObject WHERE name = 'IT room'");
		$oContainer = self::Create('RiskObject', ['name' => 'TST container '.uniqid(), 'asset_id' => Repo::FindOne("SELECT RiskAsset WHERE name = 'Container'")->GetKey()]);
		$oComponent = self::Create('RiskObject', ['name' => 'TST component '.uniqid(), 'asset_id' => $oItRoom->Get('asset_id')]);
		try {
			$oRoot = self::Instantiate($oAnalysis, $oContainer->Get('name'));
			$oLink = self::Create('lnkRiskObjectToRiskObject', ['parent_id' => $oContainer->GetKey(), 'child_id' => $oComponent->GetKey()]);
			$oChild = Repo::FindOne('SELECT RiskInstance WHERE parent_id = :p', ['p' => $oRoot->GetKey()]);
			$this->assertNotNull($oChild, 'the new component is added to the assets of the object');
			$this->assertSame('leaf', $oChild->Get('level'));
			$this->assertGreaterThan(0, Repo::Count('SELECT RiskInformationRisk WHERE instance_id = :i', ['i' => $oChild->GetKey()]));

			// Operational risks follow the tag of the object (specific ones are kept)
			$oTag = Repo::FindOne('SELECT t FROM RiskRolfTag AS t JOIN lnkRiskRolfRiskToRiskRolfTag AS l ON l.rolftag_id = t.id');
			$iTagRisks = Repo::Count('SELECT lnkRiskRolfRiskToRiskRolfTag WHERE rolftag_id = :t', ['t' => $oTag->GetKey()]);
			self::Create('RiskOperationalRisk', ['analysis_id' => $oAnalysis->GetKey(), 'instance_id' => $oChild->GetKey(), 'name' => 'Specific']);
			Repo::Update($oComponent, ['rolftag_id' => $oTag->GetKey()]);
			$this->assertSame($iTagRisks + 1, Repo::Count('SELECT RiskOperationalRisk WHERE instance_id = :i', ['i' => $oChild->GetKey()]));
			Repo::Update(self::Reload($oComponent), ['rolftag_id' => 0]);
			$this->assertSame(1, Repo::Count('SELECT RiskOperationalRisk WHERE instance_id = :i', ['i' => $oChild->GetKey()]));

			$this->assertRefused('RiskMgmt:Error:CompositionCycle',
				fn() => self::Create('lnkRiskObjectToRiskObject', ['parent_id' => $oComponent->GetKey(), 'child_id' => $oContainer->GetKey()]));

			$oLink->DBDelete();
			$this->assertNull(Repo::Get('RiskInstance', $oChild->GetKey()), 'removed from the composition, removed from the analyses');
		} finally {
			self::Reload($oAnalysis)->DBDelete();
			$oComponent->DBDelete();
			$oContainer->DBDelete();
		}
	}
}
