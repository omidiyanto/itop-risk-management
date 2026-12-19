<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Hook\PopupMenuExtension;
use ItopRiskManagement\Service\RecommendationService;
use ItopRiskManagement\Service\Repo;

/** Treatment plan implemented by changes (module itop-risk-management-bridge-change) and links to the workspace. */
class ChangeBridgeTest extends ItopTestCase
{
	public function testRecommendationCreatesItsChange(): void
	{
		if (!RecommendationService::HasChanges()) {
			$this->markTestSkipped('Change Management bridge not installed');
		}
		$oAnalysis = self::NewAnalysis();
		$oRisk = self::RiskOn(self::Instantiate($oAnalysis, 'IT room'));
		$oReco = self::Create('RiskRecommendation', ['analysis_id' => $oAnalysis->GetKey(), 'code' => 'CHG1', 'description' => 'Badge <readers> & CCTV']);
		self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco->GetKey(), 'risk_id' => $oRisk->GetKey()]);

		$oChange = RecommendationService::CreateChange(self::Reload($oReco));
		try {
			$this->assertSame(static::$iOrgId, (int)$oChange->Get('org_id'), 'organization of the analysis');
			$this->assertSame('Risk treatment CHG1: Badge <readers> & CCTV', $oChange->Get('title'));
			$this->assertStringContainsString(self::Reload($oRisk)->GetName(), html_entity_decode(strip_tags($oChange->Get('description'))));
			$this->assertStringNotContainsString('<readers>', $oChange->Get('description'), 'the text is escaped in HTML');
			$this->assertSame((int)$oChange->GetKey(), (int)self::Reload($oReco)->Get('change_id'));
			$this->assertSame(1, self::Reload($oChange)->Get('risk_recommendations_list')->Count());

			$this->expectException(\InvalidArgumentException::class);
			RecommendationService::CreateChange(self::Reload($oReco));
		} finally {
			$oChange->DBDelete();
			$this->assertSame(0, (int)self::Reload($oReco)->Get('change_id'), 'deleting the change keeps the recommendation');
		}
	}

	public function testWorkspaceIsInTheActionsMenu(): void
	{
		$oAnalysis = self::NewAnalysis();
		$oInstance = self::Instantiate($oAnalysis, 'IT room');
		$oRisk = self::RiskOn($oInstance);
		$fUrl = function ($oObject): string {
			$aItems = PopupMenuExtension::EnumItems(\iPopupMenuExtension::MENU_OBJDETAILS_ACTIONS, $oObject);
			$this->assertCount(1, $aItems);

			return $aItems[0]->GetMenuItem()['url'];
		};
		$this->assertStringContainsString('analysis_id='.$oAnalysis->GetKey().'&tab=risks', $fUrl($oAnalysis));
		$this->assertStringContainsString('tab=risks&instance_id='.$oInstance->GetKey(), $fUrl($oRisk));
		$this->assertStringContainsString('tab=assets&instance_id='.$oInstance->GetKey(), $fUrl($oInstance));
		$this->assertSame([], PopupMenuExtension::EnumItems(\iPopupMenuExtension::MENU_OBJDETAILS_ACTIONS, Repo::Get('Organization', static::$iOrgId)));
		$this->assertSame([], PopupMenuExtension::EnumItems(\iPopupMenuExtension::MENU_OBJLIST_ACTIONS, $oAnalysis));
	}
}
