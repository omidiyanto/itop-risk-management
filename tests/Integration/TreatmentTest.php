<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\RecommendationService;
use ItopRiskManagement\Service\Repo;
use ItopRiskManagement\Service\RiskService;

/** Recommendations (risk treatment plan) and residual risk acceptance. */
class TreatmentTest extends ItopTestCase
{
	private function EvaluatedRisk(): array
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'IT room');
		Repo::Update(self::Consequence($oInstance, 'F'), ['confidentiality' => 3, 'integrity' => 3, 'availability' => 3]);
		$oRisk = self::RiskOn($oInstance);
		Repo::Update($oRisk, ['threat_rate' => 2, 'vulnerability_rate' => 3, 'kind_of_measure' => 'reduction', 'reduction_amount' => 2, 'existing_controls' => 'Badge access']);

		return [$oAnalysis, self::Reload($oRisk)];
	}

	public function testRecommendationValidationAppliesTheTreatment(): void
	{
		[$oAnalysis, $oRisk] = $this->EvaluatedRisk();
		$this->assertSame(18, (int)$oRisk->Get('max_risk'));
		$this->assertSame(6, (int)$oRisk->Get('targeted_risk'));
		$oReco1 = self::Create('RiskRecommendation', ['analysis_id' => $oAnalysis->GetKey(), 'code' => 'R1', 'description' => 'CCTV', 'importance' => 'low']);
		$oReco2 = self::Create('RiskRecommendation', ['analysis_id' => $oAnalysis->GetKey(), 'code' => 'R2', 'description' => 'Fire door', 'importance' => 'high']);
		$oLink1 = self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco1->GetKey(), 'risk_id' => $oRisk->GetKey(), 'comment_after' => 'CCTV recorded']);
		$oLink2 = self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco2->GetKey(), 'risk_id' => $oRisk->GetKey(), 'comment_after' => 'Fire door installed']);
		$this->assertSame([1, 2], [(int)self::Reload($oReco1)->Get('position'), (int)self::Reload($oReco2)->Get('position')], 'planned in creation order');

		RecommendationService::ResetPositions((int)$oAnalysis->GetKey());
		$this->assertSame([2, 1], [(int)self::Reload($oReco1)->Get('position'), (int)self::Reload($oReco2)->Get('position')], 'importance first');

		// First validation: the risk still has another recommendation, nothing is applied yet
		$oHistory = RecommendationService::Validate($oLink1, 'Cameras installed');
		$this->assertFalse((bool)$oHistory->Get('is_final'));
		$this->assertSame('Badge access', self::Reload($oRisk)->Get('existing_controls'));
		$oReco1 = self::Reload($oReco1);
		$this->assertSame('implemented', $oReco1->Get('status'));
		$this->assertSame(0, (int)$oReco1->Get('position'));
		$this->assertSame(1, (int)self::Reload($oReco2)->Get('position'), 'the plan is renumbered');

		// Last validation: the new controls become the existing controls and the vulnerability is reduced
		$oHistory = RecommendationService::Validate(self::Reload($oLink2), 'Door certified');
		$this->assertTrue((bool)$oHistory->Get('is_final'));
		$this->assertSame(18, (int)$oHistory->Get('risk_before'));
		$this->assertSame(6, (int)$oHistory->Get('risk_after'));
		$oRisk = self::Reload($oRisk);
		$this->assertSame("CCTV recorded\n\nFire door installed", $oRisk->Get('existing_controls'));
		$this->assertSame(1, (int)$oRisk->Get('vulnerability_rate'));
		$this->assertSame(0, (int)$oRisk->Get('reduction_amount'));
		$this->assertSame('not_treated', $oRisk->Get('kind_of_measure'));
		$this->assertSame(6, (int)$oRisk->Get('max_risk'));
		$this->assertSame(2, Repo::Count('SELECT RiskRecommendationHistory WHERE information_risk_id = :r', ['r' => $oRisk->GetKey()]));
		$this->assertSame(1, (int)self::Reload($oReco2)->Get('counter_treated'));
	}

	public function testResidualRiskAcceptance(): void
	{
		[$oAnalysis, $oRisk] = $this->EvaluatedRisk();
		$oOwner = self::Create('Person', ['name' => 'Owner', 'first_name' => 'Risk', 'org_id' => static::$iOrgId]);
		$oApprover = self::Create('Person', ['name' => 'Approver', 'first_name' => 'Residual', 'org_id' => static::$iOrgId]);
		$oOutsider = self::Create('Person', ['name' => 'Outsider', 'first_name' => 'Not', 'org_id' => static::$iOrgId]);
		self::Create('lnkRiskAnalysisToPerson', ['analysis_id' => $oAnalysis->GetKey(), 'person_id' => $oOwner->GetKey(), 'is_risk_owner' => true]);
		self::Create('lnkRiskAnalysisToPerson', ['analysis_id' => $oAnalysis->GetKey(), 'person_id' => $oApprover->GetKey(), 'is_risk_owner' => false, 'is_residual_approver' => true]);

		$this->assertRefused('RiskMgmt:Error:OwnerNotInTeam', fn() => Repo::Update(self::Reload($oRisk), ['owner_id' => $oOutsider->GetKey()]));
		$this->assertRefused('RiskMgmt:Error:ApproverNotInTeam', fn() => Repo::Update(self::Reload($oRisk), ['residual_approver_id' => $oOwner->GetKey()]));
		Repo::Update(self::Reload($oRisk), ['owner_id' => $oOwner->GetKey(), 'residual_approver_id' => $oApprover->GetKey()]);

		$this->assertRefused('RiskMgmt:Error:DecisionThroughAction', fn() => Repo::Update(self::Reload($oRisk), ['residual_decision' => 'accepted']));

		// The approver has no user account: the decision is recorded on their behalf
		RiskService::RecordResidualDecision(self::Reload($oRisk), 'accepted', 'Residual risk within appetite');
		$oRisk = self::Reload($oRisk);
		$this->assertSame('accepted', $oRisk->Get('residual_decision'));
		$this->assertTrue((bool)$oRisk->Get('residual_performed_on_behalf'));
		$this->assertNotEmpty($oRisk->Get('residual_decided_at'));

		// Another approver: the decision no longer applies
		self::Create('lnkRiskAnalysisToPerson', ['analysis_id' => $oAnalysis->GetKey(), 'person_id' => $oOutsider->GetKey(), 'is_residual_approver' => true]);
		Repo::Update($oRisk, ['residual_approver_id' => $oOutsider->GetKey()]);
		$this->assertSame('', (string)self::Reload($oRisk)->Get('residual_decision'));

		$this->expectException(\InvalidArgumentException::class);
		RiskService::RecordResidualDecision(self::Reload($oRisk), 'maybe', '');
	}

	public function testReassessmentTriggersNeedADate(): void
	{
		[$oAnalysis, $oRisk] = $this->EvaluatedRisk();
		$oTrigger = self::Create('RiskReassessmentTrigger', ['analysis_id' => $oAnalysis->GetKey(), 'trigger_type' => 'Major incident']);
		$aLink = ['risk_id' => $oRisk->GetKey(), 'trigger_id' => $oTrigger->GetKey()];
		$this->assertRefused('RiskMgmt:Error:TriggersNeedDate', fn() => self::Create('lnkRiskInformationRiskToTrigger', $aLink));
		Repo::Update(self::Reload($oRisk), ['last_review_date' => '2026-01-31', 'review_frequency' => 'monthly']);
		$this->assertSame('2026-02-28', self::Reload($oRisk)->Get('next_reassessment_date'));
		self::Create('lnkRiskInformationRiskToTrigger', $aLink);
		$this->assertSame(1, self::Reload($oRisk)->Get('triggers_list')->Count());
	}
}
