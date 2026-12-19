<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use DBObject;
use UserRights;

/**
 * Risk treatment plan: recommendation positions, implementation (validation) and history (MONARC rules).
 */
class RecommendationService
{
	public const LINK_CLASSES = [
		'lnkRiskRecommendationToInformationRisk' => 'RiskInformationRisk',
		'lnkRiskRecommendationToOperationalRisk' => 'RiskOperationalRisk',
	];
	private const IMPORTANCE_ORDER = ['high' => 0, 'medium' => 1, 'low' => 2];

	private static bool $bValidating = false;

	/** Link created: the recommendation enters the treatment plan, and global objects get the same link. */
	public static function AfterLinkInsert(DBObject $oLink): void
	{
		if (Context::IsBulk()) {
			return;
		}
		$oRecommendation = Repo::Get('RiskRecommendation', $oLink->Get('recommendation_id'));
		if ($oRecommendation !== null) {
			$aValues = ['status' => 'active'];
			if ((int)$oRecommendation->Get('position') === 0) {
				$aValues['position'] = 1 + self::MaxPosition((int)$oRecommendation->Get('analysis_id'));
			}
			Repo::Update($oRecommendation, $aValues);
		}
		if (Context::IsPropagating()) {
			return;
		}
		$sRiskClass = self::LINK_CLASSES[get_class($oLink)];
		$oRisk = Repo::Get($sRiskClass, $oLink->Get('risk_id'));
		if ($oRisk === null) {
			return;
		}
		Context::Propagating(function () use ($oLink, $oRisk, $sRiskClass) {
			foreach (RiskService::GlobalSiblingInstances($oRisk) as $oSibling) {
				$oTwin = self::Twin($oRisk, $sRiskClass, (int)$oSibling->GetKey());
				if ($oTwin !== null && Repo::Count('SELECT '.get_class($oLink).' WHERE recommendation_id = :r AND risk_id = :k',
						['r' => $oLink->Get('recommendation_id'), 'k' => $oTwin->GetKey()]) === 0) {
					Repo::Create(get_class($oLink), ['recommendation_id' => $oLink->Get('recommendation_id'), 'risk_id' => $oTwin->GetKey(), 'comment_after' => $oLink->Get('comment_after')]);
				}
			}
		});
	}

	/** Link removed: the same on global objects, and the recommendation leaves the plan when it has no more risks. */
	public static function AfterLinkDelete(DBObject $oLink): void
	{
		if (Context::IsBulk() || self::$bValidating) {
			return;
		}
		if (!Context::IsPropagating()) {
			$oRisk = Repo::Get(self::LINK_CLASSES[get_class($oLink)], $oLink->Get('risk_id'));
			if ($oRisk !== null) {
				Context::Propagating(function () use ($oLink, $oRisk) {
					foreach (RiskService::GlobalSiblingInstances($oRisk) as $oSibling) {
						$oTwin = self::Twin($oRisk, get_class($oRisk), (int)$oSibling->GetKey());
						if ($oTwin === null) {
							continue;
						}
						foreach (Repo::Find('SELECT '.get_class($oLink).' WHERE recommendation_id = :r AND risk_id = :k', ['r' => $oLink->Get('recommendation_id'), 'k' => $oTwin->GetKey()]) as $oTwinLink) {
							$oTwinLink->DBDelete();
						}
					}
				});
			}
		}
		$oRecommendation = Repo::Get('RiskRecommendation', $oLink->Get('recommendation_id'));
		if ($oRecommendation !== null && self::LinkCount((int)$oRecommendation->GetKey()) === 0 && (int)$oRecommendation->Get('position') > 0) {
			Repo::Update($oRecommendation, ['position' => 0]);
			self::Renumber((int)$oRecommendation->Get('analysis_id'));
		}
	}

	private static function Twin(DBObject $oRisk, string $sRiskClass, int $iInstance): ?DBObject
	{
		if ($sRiskClass === 'RiskInformationRisk') {
			return RiskService::FindInformationTwin($oRisk, $iInstance);
		}
		if (!empty($oRisk->Get('rolfrisk_id'))) {
			return Repo::FindOne('SELECT RiskOperationalRisk WHERE instance_id = :i AND rolfrisk_id = :r', ['i' => $iInstance, 'r' => $oRisk->Get('rolfrisk_id')]);
		}

		return Repo::FindOne('SELECT RiskOperationalRisk WHERE instance_id = :i AND ISNULL(rolfrisk_id) AND name = :n', ['i' => $iInstance, 'n' => $oRisk->Get('name')]);
	}

	/** True when the Change Management bridge is installed: recommendations are implemented by changes. */
	public static function HasChanges(): bool
	{
		return \MetaModel::IsValidAttCode('RiskRecommendation', 'change_id');
	}

	/** Change implementing a recommendation, in the organization of its analysis; the recommendation keeps track of it. */
	public static function CreateChange(DBObject $oRecommendation): DBObject
	{
		if ((int)$oRecommendation->Get('change_id') > 0) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:WS:ChangeExists'));
		}
		$oAnalysis = Repo::Get('RiskAnalysis', $oRecommendation->Get('analysis_id'));
		$aRisks = [];
		foreach (self::LINK_CLASSES as $sLinkClass => $sRiskClass) {
			foreach (Repo::Find("SELECT $sLinkClass WHERE recommendation_id = :r", ['r' => $oRecommendation->GetKey()]) as $oLink) {
				$aRisks[] = '- '.$oLink->Get('risk_name');
			}
		}
		$sDescription = \Dict::Format('RiskMgmt:Change:Description', $oAnalysis->Get('name'), $oRecommendation->Get('code'),
			$oRecommendation->Get('description'), implode("\n", $aRisks));
		if (\MetaModel::GetAttributeDef('Change', 'description')->GetFormat() === 'html') {
			$sDescription = nl2br(\utils::EscapeHtml($sDescription));
		}
		// ITIL change management makes Change abstract: a treatment is a planned change, to be approved as a normal change
		$sClass = \MetaModel::IsAbstract('Change') ? 'NormalChange' : 'Change';
		$aValues = [
			'org_id' => $oAnalysis->Get('org_id'), 'description' => $sDescription,
			'title' => mb_substr(\Dict::Format('RiskMgmt:Change:Title', $oRecommendation->Get('code'), $oRecommendation->Get('description')), 0, 255),
		];
		// The person who asks for the change is its caller (mandatory in a new ITIL change)
		if (\MetaModel::IsValidAttCode($sClass, 'caller_id') && UserRights::GetContactId() > 0) {
			$aValues['caller_id'] = UserRights::GetContactId();
		}
		$oChange = Repo::Create($sClass, $aValues);
		Repo::Update($oRecommendation, ['change_id' => $oChange->GetKey()]);

		return $oChange;
	}

	public static function LinkCount(int $iRecommendation): int
	{
		$iCount = 0;
		foreach (array_keys(self::LINK_CLASSES) as $sLinkClass) {
			$iCount += Repo::Count("SELECT $sLinkClass WHERE recommendation_id = :r", ['r' => $iRecommendation]);
		}

		return $iCount;
	}

	private static function MaxPosition(int $iAnalysis): int
	{
		$iMax = 0;
		foreach (Repo::Find('SELECT RiskRecommendation WHERE analysis_id = :a AND position > 0', ['a' => $iAnalysis]) as $oRecommendation) {
			$iMax = max($iMax, (int)$oRecommendation->Get('position'));
		}

		return $iMax;
	}

	/** Planned recommendations, in plan order. @return DBObject[] */
	public static function Plan(int $iAnalysis): array
	{
		return Repo::Find('SELECT RiskRecommendation WHERE analysis_id = :a AND position > 0', ['a' => $iAnalysis], ['position' => true, 'code' => true]);
	}

	/** Positions become 1..n again, keeping the current order. */
	public static function Renumber(int $iAnalysis): void
	{
		foreach (self::Plan($iAnalysis) as $iIndex => $oRecommendation) {
			Repo::Update($oRecommendation, ['position' => $iIndex + 1]);
		}
	}

	/** MONARC "reset positions": importance first, then code. */
	public static function ResetPositions(int $iAnalysis): void
	{
		$aPlanned = [];
		foreach (Repo::Find('SELECT RiskRecommendation WHERE analysis_id = :a', ['a' => $iAnalysis]) as $oRecommendation) {
			if (self::LinkCount((int)$oRecommendation->GetKey()) > 0) {
				$aPlanned[] = $oRecommendation;
			} elseif ((int)$oRecommendation->Get('position') !== 0) {
				Repo::Update($oRecommendation, ['position' => 0]);
			}
		}
		usort($aPlanned, fn($a, $b) => [self::IMPORTANCE_ORDER[$a->Get('importance')] ?? 3, $a->Get('code')] <=> [self::IMPORTANCE_ORDER[$b->Get('importance')] ?? 3, $b->Get('code')]);
		foreach ($aPlanned as $iIndex => $oRecommendation) {
			Repo::Update($oRecommendation, ['position' => $iIndex + 1]);
		}
	}

	/** Moves a recommendation up (-1) or down (+1) in the plan. */
	public static function Move(DBObject $oRecommendation, int $iDirection): void
	{
		$aPlan = self::Plan((int)$oRecommendation->Get('analysis_id'));
		$aIds = array_map(fn($o) => (int)$o->GetKey(), $aPlan);
		$iIndex = array_search((int)$oRecommendation->GetKey(), $aIds, true);
		$iOther = $iIndex === false ? false : $iIndex + ($iDirection < 0 ? -1 : 1);
		if ($iIndex === false || $iOther < 0 || $iOther >= count($aPlan)) {
			return;
		}
		[$aPlan[$iIndex], $aPlan[$iOther]] = [$aPlan[$iOther], $aPlan[$iIndex]];
		foreach ($aPlan as $i => $oPlanned) {
			Repo::Update($oPlanned, ['position' => $i + 1]);
		}
	}

	/**
	 * Implements a recommendation on one risk (MONARC RecommendationRiskService::validateFor).
	 * The last recommendation of a risk applies the treatment: new controls become the existing controls, the
	 * vulnerability is reduced (information risk) or the targeted values become the current ones (operational risk).
	 */
	public static function Validate(DBObject $oLink, string $sComment): DBObject
	{
		$sRiskClass = self::LINK_CLASSES[get_class($oLink)];
		$oRisk = Repo::Get($sRiskClass, $oLink->Get('risk_id'));
		$oRecommendation = Repo::Get('RiskRecommendation', $oLink->Get('recommendation_id'));
		if ($oRisk === null || $oRecommendation === null) {
			throw new \InvalidArgumentException('Unknown recommendation or risk');
		}
		$bIsInfo = $sRiskClass === 'RiskInformationRisk';
		$bFinal = Repo::Count('SELECT '.get_class($oLink).' WHERE risk_id = :r', ['r' => $oRisk->GetKey()]) === 1;
		$oInstance = Repo::Get('RiskInstance', $oRisk->Get('instance_id'));
		$oResponsible = Repo::Get('Person', $oRecommendation->Get('responsible_id'));
		$oHistory = Repo::Create('RiskRecommendationHistory', [
			'analysis_id' => $oRecommendation->Get('analysis_id'), 'recommendation_id' => $oRecommendation->GetKey(),
			$bIsInfo ? 'information_risk_id' : 'operational_risk_id' => $oRisk->GetKey(),
			'validated_at' => date('Y-m-d H:i:s'), 'validated_by' => UserRights::GetUserFriendlyName(), 'is_final' => $bFinal,
			'implementation_comment' => $sComment, 'reco_code' => $oRecommendation->Get('code'), 'reco_description' => $oRecommendation->Get('description'),
			'reco_comment' => $oRecommendation->Get('comment'), 'reco_responsible' => $oResponsible === null ? '' : $oResponsible->GetName(),
			'reco_due_date' => $oRecommendation->Get('due_date'), 'risk_type' => $bIsInfo ? 'information' : 'operational',
			'risk_instance' => $oInstance === null ? '' : $oInstance->Get('name'),
			'risk_asset' => $bIsInfo ? (string)$oRisk->Get('asset_name') : '', 'risk_threat' => $bIsInfo ? (string)$oRisk->Get('threat_name') : '',
			'risk_vulnerability' => $bIsInfo ? (string)$oRisk->Get('vulnerability_name') : '', 'risk_op_description' => $bIsInfo ? '' : $oRisk->Get('name'),
			'risk_comment_before' => $oRisk->Get('existing_controls'), 'risk_comment_after' => $oLink->Get('comment_after'),
			'risk_before' => $bIsInfo ? $oRisk->Get('max_risk') : $oRisk->Get('net_risk'),
			'risk_after' => $bIsInfo ? $oRisk->Get('targeted_risk') : ((int)$oRisk->Get('targeted_risk') === -1 ? $oRisk->Get('net_risk') : $oRisk->Get('targeted_risk')),
		]);
		if ($bFinal) {
			$sControls = implode("\n\n", self::CommentsSinceLastFinal($oRisk, $bIsInfo, (int)$oHistory->GetKey(), (string)$oLink->Get('comment_after')));
			if ($bIsInfo) {
				// The global siblings follow through the risk after-write synchronization
				Repo::Update($oRisk, [
					'existing_controls' => $sControls,
					'vulnerability_rate' => max(0, (int)$oRisk->Get('vulnerability_rate') - (int)$oRisk->Get('reduction_amount')),
					'reduction_amount' => 0, 'kind_of_measure' => 'not_treated',
				]);
			} else {
				foreach (Repo::Find('SELECT RiskOperationalRiskImpact WHERE oprisk_id = :r', ['r' => $oRisk->GetKey()]) as $oImpact) {
					Repo::Update($oImpact, ['net_value' => $oImpact->Get('targeted_value'), 'targeted_value' => -1]);
				}
				Repo::Update($oRisk, [
					'existing_controls' => $sControls, 'mitigation' => '', 'net_prob' => $oRisk->Get('targeted_prob'), 'targeted_prob' => -1,
					'kind_of_measure' => 'not_treated',
				]);
			}
		}
		// Remove the link (and the same link on the global siblings)
		self::$bValidating = true;
		try {
			$oLink->DBDelete();
			foreach (RiskService::GlobalSiblingInstances($oRisk) as $oSibling) {
				$oTwin = self::Twin($oRisk, $sRiskClass, (int)$oSibling->GetKey());
				if ($oTwin !== null) {
					foreach (Repo::Find('SELECT '.get_class($oLink).' WHERE recommendation_id = :r AND risk_id = :k', ['r' => $oRecommendation->GetKey(), 'k' => $oTwin->GetKey()]) as $oTwinLink) {
						$oTwinLink->DBDelete();
					}
				}
			}
		} finally {
			self::$bValidating = false;
		}
		$aValues = ['counter_treated' => (int)$oRecommendation->Get('counter_treated') + 1];
		if (self::LinkCount((int)$oRecommendation->GetKey()) === 0) {
			$aValues += ['due_date' => null, 'responsible_id' => 0, 'comment' => '', 'position' => 0, 'status' => 'implemented'];
		}
		Repo::Update($oRecommendation, $aValues);
		self::Renumber((int)$oRecommendation->Get('analysis_id'));

		return $oHistory;
	}

	/** New controls of the validations of the risk since its last final validation, oldest first. @return string[] */
	private static function CommentsSinceLastFinal(DBObject $oRisk, bool $bIsInfo, int $iCurrentHistory, string $sCurrent): array
	{
		$sAttCode = $bIsInfo ? 'information_risk_id' : 'operational_risk_id';
		$aComments = $sCurrent === '' ? [] : [$sCurrent];
		$aHistory = Repo::Find("SELECT RiskRecommendationHistory WHERE $sAttCode = :r AND id != :h", ['r' => $oRisk->GetKey(), 'h' => $iCurrentHistory], ['id' => false]);
		foreach ($aHistory as $oHistory) {
			if ($oHistory->Get('is_final')) {
				break;
			}
			if ((string)$oHistory->Get('risk_comment_after') !== '') {
				$aComments[] = (string)$oHistory->Get('risk_comment_after');
			}
		}

		return array_reverse($aComments);
	}
}
