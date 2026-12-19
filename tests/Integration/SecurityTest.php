<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\Repo;
use MetaModel;
use UserRights;

class SecurityTest extends ItopTestCase
{
	public function testItemsOfAnotherAnalysisCannotBeReferenced(): void
	{
		$oAnalysisA = self::NewAnalysis();
		$oAnalysisB = self::NewAnalysis();
		$oRiskA = self::RiskOn(self::Instantiate($oAnalysisA, 'IT room'));
		$oRecoB = self::Create('RiskRecommendation', ['analysis_id' => $oAnalysisB->GetKey(), 'code' => 'B1', 'description' => 'From B']);
		$this->assertRefused('RiskMgmt:Error:OtherAnalysis',
			fn() => self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oRecoB->GetKey(), 'risk_id' => $oRiskA->GetKey()]));
		$this->assertRefused('RiskMgmt:Error:OtherAnalysis', fn() => self::Create('RiskInstanceConsequence', [
			'analysis_id' => $oAnalysisB->GetKey(), 'instance_id' => $oRiskA->Get('instance_id'),
			'impact_type_id' => Repo::FindOne("SELECT RiskImpactType WHERE analysis_id = :a AND code = 'R'", ['a' => $oAnalysisB->GetKey()])->GetKey(),
		]));
	}

	public function testProfilesSeparateKnowledgeBaseAndAnalyses(): void
	{
		$sLogin = 'riskmgmt-test-'.uniqid();
		$oPerson = self::Create('Person', ['name' => 'Analyst', 'first_name' => 'Test', 'org_id' => static::$iOrgId, 'email' => $sLogin.'@example.org']);
		$oProfiles = new \ormLinkSet('UserLocal', 'profile_list', \DBObjectSet::FromScratch('URP_UserProfile'));
		$oProfiles->AddItem(MetaModel::NewObject('URP_UserProfile', ['profileid' => Repo::FindOne("SELECT URP_Profiles WHERE name = 'Risk Analyst'")->GetKey()]));
		$oUser = self::Create('UserLocal', ['login' => $sLogin, 'password' => 'Pw-'.bin2hex(random_bytes(12)).'-9a!', 'contactid' => $oPerson->GetKey(),
			'language' => 'EN US', 'profile_list' => $oProfiles]);
		try {
			$this->assertSame(UR_ALLOWED_YES, UserRights::IsActionAllowed('RiskInformationRisk', UR_ACTION_MODIFY, null, $oUser));
			$this->assertSame(UR_ALLOWED_YES, UserRights::IsActionAllowed('RiskThreat', UR_ACTION_READ, null, $oUser));
			$this->assertNotSame(UR_ALLOWED_YES, UserRights::IsActionAllowed('RiskThreat', UR_ACTION_MODIFY, null, $oUser), 'the knowledge base is for risk managers');
			$this->assertNotSame(UR_ALLOWED_YES, UserRights::IsActionAllowed('RiskAMV', UR_ACTION_DELETE, null, $oUser));
		} finally {
			$oUser->DBDelete();
		}
	}
}
