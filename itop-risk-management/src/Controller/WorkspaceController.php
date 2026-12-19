<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Controller;

use ApplicationContext;
use Combodo\iTop\Application\TwigBase\Controller\Controller;
use Combodo\iTop\Service\Session\Session;
use DBObject;
use DBObjectSearch;
use DBObjectSet;
use Dict;
use ItopRiskManagement\Service\AnalysisCopier;
use ItopRiskManagement\Service\AnalysisTransfer;
use ItopRiskManagement\Service\CartographyService;
use ItopRiskManagement\Service\DeliverableBuilder;
use ItopRiskManagement\Service\KnowledgeBaseImporter;
use ItopRiskManagement\Service\RecommendationService;
use ItopRiskManagement\Service\Repo;
use ItopRiskManagement\Service\RiskService;
use ItopRiskManagement\Service\SoaService;
use MetaModel;
use UserRights;
use utils;

/**
 * The MONARC workspace: risk sheets edited in place, cartography, treatment plan, statement of applicability,
 * acceptance, deliverables, snapshots, export and import. Every change goes through the iTop objects, so the
 * rules of the data model, the rights and the history apply as in the iTop forms.
 */
class WorkspaceController extends Controller
{
	public const MODULE = 'itop-risk-management';
	private const TABS = ['method', 'assets', 'risks', 'oprisks', 'threats', 'cartography', 'plan', 'soa', 'acceptance', 'deliverables', 'snapshots'];
	/**
	 * MONARC method: step => checklist items as [step field of the analysis, text of the analysis to write, guide type,
	 * where the work is done: a tab, 'analysis' (its form) or 'trends' (the questionnaire, shown in the step)]
	 */
	private const METHOD = [
		'context' => [
			['init_anr_context', 'context_analysis', 'context', null], ['init_eval_context', null, null, 'trends'],
			['init_risk_context', 'threats_synthesis', 'threats', 'threats'], ['init_def_context', 'context_management', 'management', 'analysis'],
			['init_reassessment_strategy', null, null, 'analysis'], ['init_livrable_done', null, null, 'deliverables'],
		],
		'modelling' => [['model_summary', 'assets_synthesis', 'assets', 'assets'], ['model_livrable_done', null, null, 'deliverables']],
		'treatment' => [['eval_risks', null, null, 'risks'], ['eval_plan_risks', null, null, 'plan'], ['eval_livrable_done', null, null, 'deliverables']],
		'monitoring' => [['manage_risks', null, null, 'plan'], ['manage_reassessment_triggers', null, null, 'analysis']],
	];
	/** What can be changed in place: class => attributes */
	private const EDITABLE = [
		'RiskAnalysis' => ['init_anr_context', 'init_eval_context', 'init_risk_context', 'init_def_context', 'init_reassessment_strategy',
			'init_livrable_done', 'model_summary', 'model_livrable_done', 'eval_risks', 'eval_plan_risks', 'eval_livrable_done', 'manage_risks',
			'manage_reassessment_triggers', 'context_analysis', 'context_management', 'threats_synthesis', 'assets_synthesis'],
		'RiskTrendQuestion' => ['response', 'choices_list'],
		'RiskInformationRisk' => ['threat_rate', 'vulnerability_rate', 'existing_controls', 'kind_of_measure', 'reduction_amount'],
		'RiskOperationalRisk' => ['brut_prob', 'net_prob', 'targeted_prob', 'existing_controls', 'kind_of_measure'],
		'RiskOperationalRiskImpact' => ['brut_value', 'net_value', 'targeted_value'],
		'RiskInstanceConsequence' => ['confidentiality', 'integrity', 'availability', 'is_hidden'],
		'RiskThreatAssessment' => ['qualification', 'trend', 'comment'],
		'RiskSoa' => ['ex', 'lr', 'co', 'br', 'bp', 'rra', 'compliance_id', 'remarks', 'evidences', 'actions'],
	];
	/** Values sent back after a change, to refresh the row */
	private const COMPUTED = [
		'RiskInformationRisk' => ['threat_rate', 'threat_rate_auto', 'reduction_amount', 'risk_confidentiality', 'risk_integrity', 'risk_availability',
			'max_risk', 'current_level', 'targeted_risk', 'residual_level'],
		'RiskOperationalRisk' => ['brut_risk', 'net_risk', 'targeted_risk', 'net_level', 'targeted_level'],
		'RiskInstance' => ['confidentiality', 'integrity', 'availability'],
	];
	private const MAX_ROWS = 1000;
	private const FLASH = 'riskmgmt_flash';

	// ------------------------------------------------------------------ pages

	public function OperationWorkspace(): void
	{
		$this->RequireAllowed('RiskAnalysis', UR_ACTION_READ);
		$aParams = $this->PageParams();
		$oAnalysis = $this->ReadAnalysis((int)utils::ReadParam('analysis_id', 0, false, 'integer'));
		if ($oAnalysis === null) {
			$this->DisplayPage($aParams + $this->Chooser(), 'chooser');

			return;
		}
		$sTab = (string)utils::ReadParam('tab', 'risks');
		$sTab = in_array($sTab, self::TABS, true) ? $sTab : 'risks';
		$aTabs = [];
		foreach (self::TABS as $sCode) {
			$aTabs[] = ['code' => $sCode, 'label' => Dict::S('RiskMgmt:WS:Tab:'.$sCode), 'url' => $this->Url(['analysis_id' => $oAnalysis->GetKey(), 'tab' => $sCode])];
		}
		$aParams += ['analysis' => $this->Summary($oAnalysis), 'tab' => $sTab, 'tabs' => $aTabs];
		$aParams += $this->{'Tab'.ucfirst($sTab)}($oAnalysis);
		$this->DisplayPage($aParams, 'workspace');
	}

	/** Knowledge base: content and (re)import of the MONARC knowledge base. */
	public function OperationKb(): void
	{
		$this->RequireAllowed('RiskThreat', UR_ACTION_MODIFY);
		$aCounts = [];
		foreach (AnalysisTransfer::CREATABLE as $sClass) {
			$aCounts[] = ['label' => MetaModel::GetName($sClass), 'count' => Repo::Count("SELECT $sClass"), 'url' => $this->ListUrl($sClass)];
		}
		$this->DisplayPage($this->PageParams() + [
			'counts' => $aCounts,
			'languages' => [2 => 'English', 1 => 'Français', 3 => 'Deutsch', 4 => 'Nederlands'],
			'language' => (int)MetaModel::GetModuleSetting(self::MODULE, 'kb_language', 2),
		], 'kb');
	}

	/** Download of an analysis file (POST: the password is not put in the URL). */
	public function OperationExport(): void
	{
		try {
			$this->CheckPost(true);
			$oAnalysis = $this->ReadAnalysis((int)utils::ReadPostedParam('analysis_id', 0, 'integer'));
			if ($oAnalysis === null) {
				throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
			}
			$this->RequireAllowed('RiskAnalysis', UR_ACTION_BULK_READ);
			$sPassword = (string)utils::ReadPostedParam('password', '', 'raw_data');
			$sContent = AnalysisTransfer::Export($oAnalysis, $sPassword);
		} catch (\Exception $e) {
			$this->Flash('error', $this->Message($e));
			$this->Redirect($this->Url(['analysis_id' => (int)utils::ReadPostedParam('analysis_id', 0, 'integer'), 'tab' => 'snapshots']));
		}
		$sName = preg_replace('/[^A-Za-z0-9._-]+/', '_', $oAnalysis->Get('name')).'_'.date('Ymd_His').($sPassword === '' ? '.json' : '.json.enc');
		header('Content-Type: '.($sPassword === '' ? 'application/json' : 'application/octet-stream'));
		header('Content-Disposition: attachment; filename="'.$sName.'"');
		header('X-Content-Type-Options: nosniff');
		header('Cache-Control: no-store');
		echo $sContent;
	}

	/** Change of one value in a sheet (AJAX). */
	public function OperationSave(): void
	{
		try {
			$this->CheckPost(false);
			$sClass = (string)utils::ReadPostedParam('class', '', 'class');
			$sField = (string)utils::ReadPostedParam('field', '', 'field_name');
			if (!in_array($sField, self::EDITABLE[$sClass] ?? [], true)) {
				throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:NotEditable'));
			}
			$iId = (int)utils::ReadPostedParam('id', 0, 'integer');
			$oObject = $iId > 0 ? MetaModel::GetObject($sClass, $iId, false) : $this->NewThreatAssessment($sClass);
			if ($oObject === null) {
				throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
			}
			$this->CheckWritable($oObject, $sField);
			$oObject->Set($sField, $sField === 'choices_list' ? $this->PostedChoices($oObject) : $this->PostedValue($sClass, $sField));
			$oObject->IsNew() ? $oObject->DBInsert() : $oObject->DBUpdate();
			[$sOf, $aValues] = $this->Computed($oObject);
			$this->DisplayJSONPage(['ok' => true, 'id' => (int)$oObject->GetKey(), 'of' => $sOf, 'values' => $aValues]);
		} catch (\CoreCannotSaveObjectException $e) {
			$this->DisplayJSONPage(['ok' => false, 'errors' => array_values($e->getIssues())]);
		} catch (\Exception $e) {
			$this->DisplayJSONPage(['ok' => false, 'errors' => [$this->Message($e)]]);
		}
	}

	/** Actions of the forms of the workspace: POST, one-time transaction, then back to the page. */
	public function OperationAction(): void
	{
		$iAnalysis = (int)utils::ReadPostedParam('analysis_id', 0, 'integer');
		$aBack = ['analysis_id' => $iAnalysis, 'tab' => (string)utils::ReadPostedParam('tab', 'risks', 'element_identifier')];
		try {
			$this->CheckPost(true);
			$sAction = (string)utils::ReadPostedParam('action', '', 'element_identifier');
			if ($sAction === 'kb_import') {
				$this->KbImport();
				$this->Redirect($this->Url(['operation' => 'kb', 'c' => ['menu' => 'RiskManagement:KB:Import']]));
			}
			if ($sAction === 'import') {
				$aBack = ['analysis_id' => $this->Import(), 'tab' => 'assets'];
				$this->Redirect($this->Url($aBack));
			}
			$oAnalysis = $this->ReadAnalysis($iAnalysis);
			if ($oAnalysis === null) {
				throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
			}
			$iTarget = $this->RunAction($sAction, $oAnalysis);
			$aBack['analysis_id'] = $iTarget ?? $iAnalysis;
		} catch (\CoreCannotSaveObjectException $e) {
			$this->Flash('error', implode(' ', $e->getIssues()));
		} catch (\Exception $e) {
			$this->Flash('error', $this->Message($e));
		}
		$this->Redirect($this->Url($aBack));
	}

	/** @return int|null the analysis to show next, when not the current one */
	private function RunAction(string $sAction, DBObject $oAnalysis): ?int
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		switch ($sAction) {
			case 'add_asset':
				$this->RequireAllowed('RiskInstance', UR_ACTION_CREATE);
				$oInstance = Repo::Create('RiskInstance', [
					'analysis_id' => $iAnalysis, 'object_id' => (int)utils::ReadPostedParam('object_id', 0, 'integer'),
					'parent_id' => $this->InstanceOf($iAnalysis, (int)utils::ReadPostedParam('parent_id', 0, 'integer')), 'level' => 'root',
				]);
				$this->Flash('ok', Dict::Format('RiskMgmt:WS:AssetAdded', $oInstance->Get('name')));
				break;
			case 'snapshot':
				$this->RequireAllowed('RiskSnapshot', UR_ACTION_CREATE);
				AnalysisCopier::CreateSnapshot($oAnalysis, (string)utils::ReadPostedParam('comment', '', 'raw_data'));
				$this->Flash('ok', Dict::S('RiskMgmt:WS:SnapshotCreated'));
				break;
			case 'restore':
				$this->RequireAllowed('RiskAnalysis', UR_ACTION_MODIFY, $oAnalysis);
				$oSnapshot = Repo::FindOne('SELECT RiskSnapshot WHERE id = :s AND analysis_id = :a',
					['s' => (int)utils::ReadPostedParam('snapshot_id', 0, 'integer'), 'a' => $iAnalysis]);
				if ($oSnapshot === null) {
					throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
				}
				AnalysisCopier::Restore($oSnapshot);
				$this->Flash('ok', Dict::S('RiskMgmt:WS:SnapshotRestored'));
				break;
			case 'duplicate':
				$this->RequireAllowed('RiskAnalysis', UR_ACTION_CREATE);
				$sName = trim((string)utils::ReadPostedParam('name', '', 'raw_data'));
				$oCopy = AnalysisCopier::Duplicate($oAnalysis, $sName === '' ? Dict::Format('RiskMgmt:WS:CopyOf', $oAnalysis->Get('name')) : $sName);
				$this->Flash('ok', Dict::S('RiskMgmt:WS:Duplicated'));

				return (int)$oCopy->GetKey();
			case 'reco_move':
			case 'reco_reset':
				$this->RequireAllowed('RiskRecommendation', UR_ACTION_MODIFY);
				if ($sAction === 'reco_reset') {
					RecommendationService::ResetPositions($iAnalysis);
				} else {
					$oReco = $this->Child('RiskRecommendation', (int)utils::ReadPostedParam('recommendation_id', 0, 'integer'), $iAnalysis);
					RecommendationService::Move($oReco, utils::ReadPostedParam('direction', 'down', 'element_identifier') === 'up' ? -1 : 1);
				}
				break;
			case 'reco_change':
				$this->RequireAllowed('Change', UR_ACTION_CREATE);
				$this->RequireAllowed('RiskRecommendation', UR_ACTION_MODIFY);
				if (!RecommendationService::HasChanges()) {
					throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:UnknownAction'));
				}
				$oChange = RecommendationService::CreateChange($this->Child('RiskRecommendation', (int)utils::ReadPostedParam('recommendation_id', 0, 'integer'), $iAnalysis));
				$this->Flash('ok', Dict::Format('RiskMgmt:WS:ChangeCreated', $oChange->Get('ref')));
				break;
			case 'reco_validate':
				$this->RequireAllowed('RiskRecommendation', UR_ACTION_MODIFY);
				$sLinkClass = utils::ReadPostedParam('link_class', '', 'class');
				if (!array_key_exists($sLinkClass, RecommendationService::LINK_CLASSES)) {
					throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
				}
				$oLink = $this->Child($sLinkClass, (int)utils::ReadPostedParam('link_id', 0, 'integer'), $iAnalysis);
				RecommendationService::Validate($oLink, (string)utils::ReadPostedParam('comment', '', 'raw_data'));
				$this->Flash('ok', Dict::S('RiskMgmt:WS:Validated'));
				break;
			case 'decision':
				$sRiskClass = utils::ReadPostedParam('risk_class', '', 'class');
				if (!in_array($sRiskClass, ['RiskInformationRisk', 'RiskOperationalRisk'], true)) {
					throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
				}
				$oRisk = $this->Child($sRiskClass, (int)utils::ReadPostedParam('risk_id', 0, 'integer'), $iAnalysis);
				$this->RequireAllowed($sRiskClass, UR_ACTION_MODIFY, $oRisk);
				RiskService::RecordResidualDecision($oRisk, (string)utils::ReadPostedParam('decision', '', 'element_identifier'),
					(string)utils::ReadPostedParam('justification', '', 'raw_data'));
				$this->Flash('ok', Dict::S('RiskMgmt:WS:DecisionRecorded'));
				break;
			case 'deliverable':
				$this->RequireAllowed('RiskDeliverable', UR_ACTION_CREATE);
				$aValues = [];
				foreach (['doc_type', 'name', 'version', 'status', 'classification', 'customer_responsible', 'manager_responsible', 'summary'] as $sAttCode) {
					$aValues[$sAttCode] = (string)utils::ReadPostedParam($sAttCode, '', 'raw_data');
				}
				$aValues['referential_id'] = (int)utils::ReadPostedParam('referential_id', 0, 'integer');
				$aValues['record_id'] = (int)utils::ReadPostedParam('record_id', 0, 'integer');
				$oDeliverable = DeliverableBuilder::Generate($oAnalysis, $aValues);
				$this->Flash('ok', Dict::Format('RiskMgmt:WS:DeliverableCreated', $oDeliverable->Get('name')));
				break;
			default:
				throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:UnknownAction'));
		}

		return null;
	}

	private function Import(): int
	{
		$this->RequireAllowed('RiskAnalysis', UR_ACTION_CREATE);
		$iOrg = (int)utils::ReadPostedParam('org_id', 0, 'integer');
		if (MetaModel::GetObject('Organization', $iOrg, false) === null) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:Error:OrgRequired'));
		}
		$oDocument = utils::ReadPostedDocument('file');
		if ($oDocument === null || $oDocument->IsEmpty()) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:NoFile'));
		}
		set_time_limit(0);
		[$oAnalysis, $aWarnings] = AnalysisTransfer::Import($oDocument->GetData(), (string)utils::ReadPostedParam('password', '', 'raw_data'), $iOrg,
			trim((string)utils::ReadPostedParam('name', '', 'raw_data')));
		$this->Flash('ok', Dict::S('RiskMgmt:WS:Imported'));
		foreach (array_slice($aWarnings, 0, 50) as $sWarning) {
			$this->Flash('warning', $sWarning);
		}
		if (count($aWarnings) > 50) {
			$this->Flash('warning', Dict::Format('RiskMgmt:WS:MoreWarnings', count($aWarnings) - 50));
		}

		return (int)$oAnalysis->GetKey();
	}

	private function KbImport(): void
	{
		$this->RequireAllowed('RiskThreat', UR_ACTION_MODIFY);
		set_time_limit(0);
		$iLanguage = (int)utils::ReadPostedParam('language', 2, 'integer');
		$aStats = (new KnowledgeBaseImporter($iLanguage))->ImportAll(utils::GetAbsoluteModulePath(self::MODULE).'data/monarc_data.sql');
		$this->Flash('ok', Dict::S('RiskMgmt:WS:KbImported').' '.json_encode($aStats, JSON_UNESCAPED_UNICODE));
	}

	// ------------------------------------------------------------------ tabs

	private function Chooser(): array
	{
		$aAnalyses = [];
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL('SELECT RiskAnalysis'), ['name' => true]);
		while ($oAnalysis = $oSet->Fetch()) {
			$aAnalyses[] = [
				'name' => $oAnalysis->Get('name'), 'org' => $oAnalysis->Get('org_name'),
				'type' => $oAnalysis->GetEditValue('analysis_type'), 'status' => $oAnalysis->GetEditValue('status'),
				'url' => $this->Url(['analysis_id' => $oAnalysis->GetKey()]),
			];
		}
		$aOrgs = [];
		$oSet = new DBObjectSet(DBObjectSearch::FromOQL('SELECT Organization'), ['name' => true]);
		while ($oOrg = $oSet->Fetch()) {
			$aOrgs[(int)$oOrg->GetKey()] = $oOrg->GetName();
		}

		return [
			'analyses' => $aAnalyses, 'orgs' => $aOrgs, 'new_url' => $this->NewUrl('RiskAnalysis'),
			'can_create' => UserRights::IsActionAllowed('RiskAnalysis', UR_ACTION_CREATE) === UR_ALLOWED_YES,
		];
	}

	private function TabAssets(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aInstances = $this->Instances($iAnalysis);
		$iSelected = (int)utils::ReadParam('instance_id', 0, false, 'integer');
		$aConsequences = [];
		if (isset($aInstances[$iSelected])) {
			$aTypes = [];
			foreach (Repo::Find("SELECT RiskImpactType WHERE analysis_id = :a AND code NOT IN ('C', 'I', 'A')", ['a' => $iAnalysis], ['position' => true]) as $oType) {
				$aTypes[(int)$oType->GetKey()] = (int)$oType->Get('position');
			}
			foreach (Repo::Find('SELECT RiskInstanceConsequence WHERE instance_id = :i', ['i' => $iSelected]) as $oConsequence) {
				if (isset($aTypes[(int)$oConsequence->Get('impact_type_id')])) {
					$aConsequences[] = [
						'id' => (int)$oConsequence->GetKey(), 'type' => $oConsequence->Get('impact_type_code').' - '.$oConsequence->Get('impact_type_name'),
						'position' => $aTypes[(int)$oConsequence->Get('impact_type_id')],
						'confidentiality' => (int)$oConsequence->Get('confidentiality'), 'integrity' => (int)$oConsequence->Get('integrity'),
						'availability' => (int)$oConsequence->Get('availability'), 'is_hidden' => (bool)$oConsequence->Get('is_hidden'),
					];
				}
			}
			usort($aConsequences, fn($a, $b) => $a['position'] <=> $b['position']);
		}
		$aLibrary = [];
		foreach (Repo::Find('SELECT RiskObject', [], ['name' => true]) as $oObject) {
			$aLibrary[(string)$oObject->Get('category_name') ?: '-'][(int)$oObject->GetKey()] = $oObject->Get('name').($oObject->Get('scope') === 'global' ? ' ⊕' : '');
		}
		ksort($aLibrary);

		return [
			'instances' => $aInstances, 'selected' => $aInstances[$iSelected] ?? null, 'consequences' => $aConsequences,
			'impact_scale' => $this->Scale($oAnalysis, 'impact'), 'library' => $aLibrary,
			'can_edit' => $this->CanChange($oAnalysis, 'RiskInstanceConsequence'), 'can_add' => $this->CanChange($oAnalysis, 'RiskInstance', UR_ACTION_CREATE),
		];
	}

	private function TabRisks(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aInstances = $this->Instances($iAnalysis);
		[$oSearch, $aFilters] = $this->RiskSearch('RiskInformationRisk', $iAnalysis, $aInstances, 'current_level');
		$oSet = new DBObjectSet($oSearch, ['max_risk' => false], ['a' => $iAnalysis, 'i' => $aFilters['instance_id'], 'l' => $aFilters['level'], 'k' => $aFilters['kind']]);
		$oSet->SetLimit(self::MAX_ROWS + 1);
		$aRows = [];
		while ($oRisk = $oSet->Fetch()) {
			$aInstance = $aInstances[(int)$oRisk->Get('instance_id')] ?? ['name' => '', 'confidentiality' => -1, 'integrity' => -1, 'availability' => -1];
			$aRows[] = $this->Values($oRisk, ['id', 'threat_rate', 'threat_rate_auto', 'vulnerability_rate', 'existing_controls', 'kind_of_measure', 'reduction_amount',
					'risk_confidentiality', 'risk_integrity', 'risk_availability', 'max_risk', 'current_level', 'targeted_risk', 'residual_level', 'is_specific']) + [
				'url' => ApplicationContext::MakeObjectUrl('RiskInformationRisk', $oRisk->GetKey()), 'instance' => $aInstance['name'],
				'c' => $aInstance['confidentiality'], 'i' => $aInstance['integrity'], 'a' => $aInstance['availability'],
				'threat' => $oRisk->Get('threat_code').' - '.$oRisk->Get('threat_name'),
				'vulnerability' => $oRisk->Get('vulnerability_code').' - '.$oRisk->Get('vulnerability_name'),
			];
		}

		return [
			'rows' => array_slice($aRows, 0, self::MAX_ROWS), 'truncated' => count($aRows) > self::MAX_ROWS, 'filters' => $aFilters, 'instances' => $aInstances,
			'threat_scale' => $this->Scale($oAnalysis, 'threat'), 'vulnerability_scale' => $this->Scale($oAnalysis, 'vulnerability'),
			'reduction_scale' => array_filter($this->Scale($oAnalysis, 'vulnerability'), fn($iValue) => $iValue >= 0, ARRAY_FILTER_USE_KEY),
			'kinds' => MetaModel::GetAttributeDef('RiskInformationRisk', 'kind_of_measure')->GetAllowedValues(),
			'levels' => MetaModel::GetAttributeDef('RiskInformationRisk', 'current_level')->GetAllowedValues(),
			'can_edit' => $this->CanChange($oAnalysis, 'RiskInformationRisk'),
		];
	}

	private function TabOprisks(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aInstances = $this->Instances($iAnalysis);
		$aTypes = [];
		foreach (Repo::Find('SELECT RiskOpImpactType WHERE analysis_id = :a AND is_hidden = 0', ['a' => $iAnalysis], ['position' => true]) as $oType) {
			$aTypes[(int)$oType->GetKey()] = $oType->Get('name');
		}
		$aImpacts = [];
		foreach (Repo::Find('SELECT RiskOperationalRiskImpact WHERE analysis_id = :a', ['a' => $iAnalysis]) as $oImpact) {
			$aImpacts[(int)$oImpact->Get('oprisk_id')][(int)$oImpact->Get('op_impact_type_id')] = $this->Values($oImpact, ['id', 'brut_value', 'net_value', 'targeted_value']);
		}
		[$oSearch, $aFilters] = $this->RiskSearch('RiskOperationalRisk', $iAnalysis, $aInstances, 'net_level');
		$oSet = new DBObjectSet($oSearch, ['net_risk' => false], ['a' => $iAnalysis, 'i' => $aFilters['instance_id'], 'l' => $aFilters['level'], 'k' => $aFilters['kind']]);
		$oSet->SetLimit(self::MAX_ROWS + 1);
		$aRows = [];
		while ($oRisk = $oSet->Fetch()) {
			$aRows[] = $this->Values($oRisk, ['id', 'code', 'name', 'brut_prob', 'net_prob', 'targeted_prob', 'brut_risk', 'net_risk', 'targeted_risk',
					'net_level', 'targeted_level', 'existing_controls', 'kind_of_measure', 'is_specific']) + [
				'url' => ApplicationContext::MakeObjectUrl('RiskOperationalRisk', $oRisk->GetKey()),
				'instance' => $aInstances[(int)$oRisk->Get('instance_id')]['name'] ?? '', 'impacts' => $aImpacts[(int)$oRisk->GetKey()] ?? [],
			];
		}

		return [
			'rows' => array_slice($aRows, 0, self::MAX_ROWS), 'truncated' => count($aRows) > self::MAX_ROWS, 'filters' => $aFilters, 'instances' => $aInstances,
			'types' => $aTypes, 'show_brut' => (bool)$oAnalysis->Get('show_rolf_brut'),
			'likelihood_scale' => $this->Scale($oAnalysis, 'op_likelihood'), 'impact_scale' => $this->Scale($oAnalysis, 'op_impact'),
			'kinds' => MetaModel::GetAttributeDef('RiskOperationalRisk', 'kind_of_measure')->GetAllowedValues(),
			'levels' => MetaModel::GetAttributeDef('RiskOperationalRisk', 'net_level')->GetAllowedValues(),
			'can_edit' => $this->CanChange($oAnalysis, 'RiskOperationalRisk'),
		];
	}

	private function TabMethod(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aGuides = [];
		foreach (Repo::Find('SELECT RiskGuide') as $oGuide) {
			$aGuides[$oGuide->Get('type')] = $oGuide->Get('description');
		}
		$aSteps = [];
		foreach (self::METHOD as $sStep => $aItems) {
			$aRows = [];
			foreach ($aItems as [$sCheck, $sText, $sGuide, $sWhere]) {
				$aRows[] = [
					'field' => $sCheck, 'label' => MetaModel::GetLabel('RiskAnalysis', $sCheck), 'done' => (bool)$oAnalysis->Get($sCheck),
					'text_field' => $sText, 'text_label' => $sText === null ? '' : MetaModel::GetLabel('RiskAnalysis', $sText),
					'text' => $sText === null ? '' : $oAnalysis->Get($sText), 'guide' => $aGuides[$sGuide] ?? '', 'trends' => $sWhere === 'trends',
					'url' => match ($sWhere) {
						null, 'trends' => '',
						'analysis' => ApplicationContext::MakeObjectUrl('RiskAnalysis', $iAnalysis),
						default => $this->Url(['analysis_id' => $iAnalysis, 'tab' => $sWhere]),
					},
				];
			}
			$aSteps[] = ['label' => Dict::S('RiskMgmt:WS:Step:'.$sStep), 'items' => $aRows];
		}
		$aQuestions = [];
		foreach (Repo::Find('SELECT RiskTrendQuestion WHERE analysis_id = :a', ['a' => $iAnalysis], ['position' => true]) as $oQuestion) {
			$aChoices = [];
			foreach ($oQuestion->Get('choices_list') as $oLink) {
				$aChoices[(int)$oLink->Get('choice_id')] = $oLink->Get('choice_name');
			}
			// The choices offered are those of the question in the knowledge base (none for a question imported alone)
			$aOptions = [];
			if ($oQuestion->Get('type') === 'choice') {
				foreach (Repo::Find('SELECT RiskQuestionChoice WHERE question_id = :q', ['q' => Repo::Int($oQuestion, 'question_id')], ['position' => true]) as $oChoice) {
					$aOptions[(int)$oChoice->GetKey()] = $oChoice->Get('name');
				}
			}
			$aQuestions[] = $this->Values($oQuestion, ['id', 'name', 'type', 'multichoice', 'response']) + [
				'choices' => implode(', ', $aChoices), 'selected' => array_keys($aChoices), 'options' => $aOptions,
				'url' => ApplicationContext::MakeObjectUrl('RiskTrendQuestion', $oQuestion->GetKey()),
			];
		}

		return [
			'steps' => $aSteps, 'questions' => $aQuestions, 'can_edit' => $this->CanChange($oAnalysis, 'RiskAnalysis'),
			'can_answer' => $this->CanChange($oAnalysis, 'RiskTrendQuestion'),
		];
	}

	private function TabThreats(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aAssessments = [];
		foreach (Repo::Find('SELECT RiskThreatAssessment WHERE analysis_id = :a', ['a' => $iAnalysis]) as $oAssessment) {
			$aAssessments[(int)$oAssessment->Get('threat_id')] = $this->Values($oAssessment, ['id', 'qualification', 'trend', 'comment']);
		}
		$aRows = [];
		$sOql = 'SELECT t FROM RiskThreat AS t JOIN RiskInformationRisk AS r ON r.threat_id = t.id WHERE r.analysis_id = :a';
		foreach (Repo::Find($sOql, ['a' => $iAnalysis], ['code' => true]) as $oThreat) {
			$aCriteria = array_filter(['C' => $oThreat->Get('confidentiality'), 'I' => $oThreat->Get('integrity'), 'A' => $oThreat->Get('availability')]);
			$aRows[] = [
				'threat_id' => (int)$oThreat->GetKey(), 'code' => $oThreat->Get('code'), 'name' => $oThreat->Get('name'), 'theme' => $oThreat->Get('theme_name'),
				'criteria' => implode('', array_keys($aCriteria)),
				'assessment' => $aAssessments[(int)$oThreat->GetKey()] ?? ['id' => 0, 'qualification' => -1, 'trend' => 'none', 'comment' => ''],
			];
		}

		return [
			'rows' => $aRows, 'threat_scale' => $this->Scale($oAnalysis, 'threat'),
			'trends' => MetaModel::GetAttributeDef('RiskThreatAssessment', 'trend')->GetAllowedValues(),
			'can_edit' => $this->CanChange($oAnalysis, 'RiskThreatAssessment', UR_ACTION_CREATE) && $this->CanChange($oAnalysis, 'RiskThreatAssessment'),
		];
	}

	private function TabCartography(DBObject $oAnalysis): array
	{
		return ['maps' => CartographyService::Build($oAnalysis)];
	}

	private function TabPlan(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aLinks = [];
		foreach (RecommendationService::LINK_CLASSES as $sLinkClass => $sRiskClass) {
			foreach (Repo::Find("SELECT $sLinkClass WHERE analysis_id = :a", ['a' => $iAnalysis]) as $oLink) {
				$oRisk = Repo::Get($sRiskClass, $oLink->Get('risk_id'));
				$aLinks[(int)$oLink->Get('recommendation_id')][] = [
					'link_class' => $sLinkClass, 'link_id' => (int)$oLink->GetKey(), 'risk' => $oLink->Get('risk_name'),
					'level' => $oRisk === null ? '' : $oRisk->Get($sRiskClass === 'RiskInformationRisk' ? 'current_level' : 'net_level'),
					'value' => $oRisk === null ? '' : $oRisk->Get($sRiskClass === 'RiskInformationRisk' ? 'max_risk' : 'net_risk'),
					'comment_after' => $oLink->Get('comment_after'), 'url' => ApplicationContext::MakeObjectUrl($sRiskClass, $oLink->Get('risk_id')),
				];
			}
		}
		$aPlan = [];
		$aOthers = [];
		$bChanges = RecommendationService::HasChanges();
		foreach (Repo::Find('SELECT RiskRecommendation WHERE analysis_id = :a', ['a' => $iAnalysis], ['position' => true, 'code' => true]) as $oReco) {
			$oChange = $bChanges ? Repo::Get('Change', $oReco->Get('change_id')) : null;
			$aRow = $this->Values($oReco, ['id', 'code', 'description', 'importance', 'position', 'due_date', 'status', 'comment', 'counter_treated']) + [
				'responsible' => $oReco->Get('responsible_id') ? $oReco->Get('responsible_id_friendlyname') : '',
				'importance_label' => $oReco->GetEditValue('importance'), 'status_label' => $oReco->GetEditValue('status'),
				'url' => ApplicationContext::MakeObjectUrl('RiskRecommendation', $oReco->GetKey()), 'links' => $aLinks[(int)$oReco->GetKey()] ?? [],
				'change' => $oChange === null ? null : ['ref' => $oChange->Get('ref'), 'status' => $oChange->GetStateLabel(),
					'url' => ApplicationContext::MakeObjectUrl('Change', $oChange->GetKey())],
			];
			if ((int)$oReco->Get('position') > 0) {
				$aPlan[] = $aRow;
			} else {
				$aOthers[] = $aRow;
			}
		}
		$aHistory = [];
		foreach (Repo::Find('SELECT RiskRecommendationHistory WHERE analysis_id = :a', ['a' => $iAnalysis], ['validated_at' => false]) as $oHistory) {
			$aHistory[] = $this->Values($oHistory, ['validated_at', 'validated_by', 'is_final', 'implementation_comment', 'reco_code', 'risk_instance',
				'risk_threat', 'risk_vulnerability', 'risk_op_description', 'risk_before', 'risk_after']);
		}

		return [
			'plan' => $aPlan, 'others' => $aOthers, 'history' => $aHistory, 'new_url' => $this->NewUrl('RiskRecommendation', ['analysis_id' => $iAnalysis]),
			'can_edit' => $this->CanChange($oAnalysis, 'RiskRecommendation'),
			'can_create_change' => $bChanges && $this->CanChange($oAnalysis, 'RiskRecommendation')
				&& UserRights::IsActionAllowed('Change', UR_ACTION_CREATE) === UR_ALLOWED_YES,
		];
	}

	private function TabSoa(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aReferentials = [];
		foreach (Repo::Find('SELECT RiskReferential AS r JOIN lnkRiskAnalysisToRiskReferential AS l ON l.referential_id = r.id WHERE l.analysis_id = :a',
			['a' => $iAnalysis], ['name' => true]) as $oReferential) {
			$aReferentials[(int)$oReferential->GetKey()] = $oReferential->Get('name');
		}
		$iReferential = (int)utils::ReadParam('referential_id', 0, false, 'integer');
		$iReferential = isset($aReferentials[$iReferential]) ? $iReferential : (int)array_key_first($aReferentials);
		$aSoa = Repo::Find('SELECT RiskSoa WHERE analysis_id = :a AND referential_id = :r', ['a' => $iAnalysis, 'r' => $iReferential], ['measure_code' => true]);
		$aRisks = SoaService::RisksByMeasure($iAnalysis, array_map(fn($o) => (int)$o->Get('measure_id'), $aSoa));
		$aRows = [];
		foreach ($aSoa as $oSoa) {
			$aMeasureRisks = $aRisks[(int)$oSoa->Get('measure_id')] ?? [];
			$aRows[] = $this->Values($oSoa, ['id', 'measure_code', 'measure_name', 'category_name', 'ex', 'lr', 'co', 'br', 'bp', 'rra', 'compliance_id',
					'remarks', 'evidences', 'actions']) + [
				'info_risks' => count($aMeasureRisks['info'] ?? []), 'op_risks' => count($aMeasureRisks['op'] ?? []),
				'url' => ApplicationContext::MakeObjectUrl('RiskSoa', $oSoa->GetKey()),
			];
		}
		usort($aRows, fn($a, $b) => strnatcmp($a['measure_code'], $b['measure_code']));
		$aLevels = [];
		foreach (Repo::Find('SELECT RiskSoaScaleComment WHERE analysis_id = :a AND is_hidden = 0', ['a' => $iAnalysis], ['level' => true]) as $oLevel) {
			$aLevels[(int)$oLevel->GetKey()] = $oLevel->Get('level').' - '.$oLevel->Get('name');
		}

		return [
			'referentials' => $aReferentials, 'referential_id' => $iReferential, 'rows' => $aRows, 'compliance_options' => [0 => '-'] + $aLevels,
			'can_edit' => $this->CanChange($oAnalysis, 'RiskSoa'),
			'referentials_url' => utils::GetAbsoluteUrlAppRoot().'pages/UI.php?'.http_build_query(['operation' => 'modify', 'class' => 'RiskAnalysis', 'id' => $iAnalysis]),
		];
	}

	private function TabAcceptance(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$iContact = (int)UserRights::GetContactId();
		$aRows = [];
		foreach (['RiskInformationRisk' => ['targeted_risk', 'residual_level'], 'RiskOperationalRisk' => ['targeted_risk', 'targeted_level']] as $sClass => [$sValue, $sLevel]) {
			foreach (Repo::Find("SELECT $sClass WHERE analysis_id = :a AND residual_approver_id != 0", ['a' => $iAnalysis]) as $oRisk) {
				$iApprover = (int)$oRisk->Get('residual_approver_id');
				$aRows[] = $this->Values($oRisk, ['id', 'residual_decision', 'residual_decided_at', 'residual_justification', 'residual_performed_by',
						'residual_performed_on_behalf']) + [
					'class' => $sClass, 'name' => $oRisk->GetName(), 'value' => (int)$oRisk->Get($sValue), 'level' => $oRisk->Get($sLevel),
					'approver' => $oRisk->Get('residual_approver_id_friendlyname'), 'url' => ApplicationContext::MakeObjectUrl($sClass, $oRisk->GetKey()),
					'can_decide' => $iApprover === $iContact || Repo::Count('SELECT User WHERE contactid = :p', ['p' => $iApprover]) === 0,
				];
			}
		}

		return [
			'rows' => $aRows,
			'without_approver' => Repo::Count("SELECT RiskInformationRisk WHERE analysis_id = :a AND residual_approver_id = 0 AND residual_level = 'high'", ['a' => $iAnalysis])
				+ Repo::Count("SELECT RiskOperationalRisk WHERE analysis_id = :a AND residual_approver_id = 0 AND targeted_level = 'high'", ['a' => $iAnalysis]),
			'decisions' => array_intersect_key(MetaModel::GetAttributeDef('RiskInformationRisk', 'residual_decision')->GetAllowedValues(), ['accepted' => 1, 'not_accepted' => 1]),
		];
	}

	private function TabDeliverables(DBObject $oAnalysis): array
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aRows = [];
		foreach (Repo::Find('SELECT RiskDeliverable WHERE analysis_id = :a', ['a' => $iAnalysis], ['generated_at' => false]) as $oDeliverable) {
			$oDocument = $oDeliverable->Get('document');
			$aRows[] = $this->Values($oDeliverable, ['name', 'version', 'status', 'generated_at']) + [
				'type' => $oDeliverable->GetEditValue('doc_type'), 'status_label' => $oDeliverable->GetEditValue('status'), 'url' => ApplicationContext::MakeObjectUrl('RiskDeliverable', $oDeliverable->GetKey()),
				'download' => $oDocument->IsEmpty() ? '' : $oDocument->GetDownloadURL('RiskDeliverable', $oDeliverable->GetKey(), 'document'),
			];
		}
		$aReferentials = [];
		foreach (Repo::Find('SELECT RiskReferential AS r JOIN lnkRiskAnalysisToRiskReferential AS l ON l.referential_id = r.id WHERE l.analysis_id = :a', ['a' => $iAnalysis]) as $oRef) {
			$aReferentials[(int)$oRef->GetKey()] = $oRef->Get('name');
		}
		$aRecords = [];
		foreach (Repo::Find('SELECT RiskRecord WHERE analysis_id = :a', ['a' => $iAnalysis], ['name' => true]) as $oRecord) {
			$aRecords[(int)$oRecord->GetKey()] = $oRecord->Get('name');
		}

		return [
			'rows' => $aRows, 'types' => MetaModel::GetAttributeDef('RiskDeliverable', 'doc_type')->GetAllowedValues(),
			'statuses' => MetaModel::GetAttributeDef('RiskDeliverable', 'status')->GetAllowedValues(), 'referentials' => $aReferentials, 'records' => $aRecords,
			'manager' => $oAnalysis->Get('manager_id') ? $oAnalysis->Get('manager_id_friendlyname') : UserRights::GetUserFriendlyName(),
			'can_edit' => $this->CanChange($oAnalysis, 'RiskDeliverable', UR_ACTION_CREATE),
		];
	}

	private function TabSnapshots(DBObject $oAnalysis): array
	{
		$aRows = [];
		foreach (Repo::Find('SELECT RiskSnapshot WHERE analysis_id = :a', ['a' => $oAnalysis->GetKey()], ['created_at' => false]) as $oSnapshot) {
			$aRows[] = $this->Values($oSnapshot, ['id', 'comment', 'created_at']) + [
				'view' => $this->Url(['analysis_id' => $oSnapshot->Get('snapshot_id')]),
				'delete' => utils::GetAbsoluteUrlAppRoot().'pages/UI.php?'.http_build_query(['operation' => 'delete', 'class' => 'RiskSnapshot', 'id' => $oSnapshot->GetKey()]),
			];
		}
		$bLive = $oAnalysis->Get('analysis_type') === 'analysis';

		return [
			'rows' => $aRows,
			'can_snapshot' => $bLive && UserRights::IsActionAllowed('RiskSnapshot', UR_ACTION_CREATE) === UR_ALLOWED_YES,
			'can_restore' => $bLive && UserRights::IsActionAllowed('RiskAnalysis', UR_ACTION_MODIFY) === UR_ALLOWED_YES,
			'can_duplicate' => UserRights::IsActionAllowed('RiskAnalysis', UR_ACTION_CREATE) === UR_ALLOWED_YES,
			'export_url' => $this->Url(['operation' => 'export']),
		];
	}

	// ------------------------------------------------------------------ helpers

	private function PageParams(): array
	{
		$this->AddLinkedStylesheet(utils::GetAbsoluteUrlModulesRoot().self::MODULE.'/assets/workspace.css');
		$this->AddLinkedScript(utils::GetAbsoluteUrlModulesRoot().self::MODULE.'/assets/workspace.js');
		$aMessages = Session::Get(self::FLASH, []);
		Session::Unset(self::FLASH);

		return [
			'messages' => is_array($aMessages) ? $aMessages : [], 'transaction_id' => utils::GetNewTransactionId(),
			'save_url' => $this->Url(['operation' => 'save']), 'action_url' => $this->Url(['operation' => 'action']), 'home_url' => $this->Url(),
			'filter_url' => utils::GetAbsoluteUrlAppRoot().'pages/exec.php',
		];
	}

	private function Summary(DBObject $oAnalysis): array
	{
		$bSnapshot = $oAnalysis->Get('analysis_type') === 'snapshot';
		$oParent = $bSnapshot ? Repo::FindOne('SELECT RiskSnapshot WHERE snapshot_id = :s', ['s' => $oAnalysis->GetKey()]) : null;

		return $this->Values($oAnalysis, ['id', 'name', 'org_name', 'analysis_type', 'status', 'info_threshold_low', 'info_threshold_high',
				'op_threshold_low', 'op_threshold_high']) + [
			'is_snapshot' => $bSnapshot, 'url' => ApplicationContext::MakeObjectUrl('RiskAnalysis', $oAnalysis->GetKey()),
			'live_url' => $oParent === null ? '' : $this->Url(['analysis_id' => $oParent->Get('analysis_id'), 'tab' => 'snapshots']),
			'type_label' => $oAnalysis->GetEditValue('analysis_type'),
		];
	}

	/** @return array<int, array> the assets of the analysis in tree order */
	private function Instances(int $iAnalysis): array
	{
		$aChildren = [];
		foreach (Repo::Find('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $iAnalysis], ['position' => true]) as $oInstance) {
			$aChildren[(int)$oInstance->Get('parent_id')][] = $oInstance;
		}
		$aInstances = [];
		$fVisit = function (int $iParent, int $iDepth) use (&$fVisit, &$aInstances, $aChildren, $iAnalysis): void {
			foreach ($aChildren[$iParent] ?? [] as $oInstance) {
				$iId = (int)$oInstance->GetKey();
				$aInstances[$iId] = $this->Values($oInstance, ['id', 'name', 'level', 'confidentiality', 'integrity', 'availability',
						'confidentiality_inherited', 'integrity_inherited', 'availability_inherited', 'asset_type', 'scope']) + [
					'depth' => $iDepth, 'indent' => str_repeat('— ', $iDepth), 'url' => ApplicationContext::MakeObjectUrl('RiskInstance', $iId),
					'select_url' => $this->Url(['analysis_id' => $iAnalysis, 'tab' => 'assets', 'instance_id' => $iId]),
					'risks_url' => $this->Url(['analysis_id' => $iAnalysis, 'tab' => 'risks', 'instance_id' => $iId]),
					'oprisks_url' => $this->Url(['analysis_id' => $iAnalysis, 'tab' => 'oprisks', 'instance_id' => $iId]),
				];
				$fVisit($iId, $iDepth + 1);
			}
		};
		$fVisit(0, 0);

		return $aInstances;
	}

	/** Search of a risk sheet with its filters: asset (and its components), level, treatment. */
	private function RiskSearch(string $sClass, int $iAnalysis, array $aInstances, string $sLevelAttCode): array
	{
		$iInstance = (int)utils::ReadParam('instance_id', 0, false, 'integer');
		$aFilters = [
			'instance_id' => isset($aInstances[$iInstance]) ? $iInstance : 0,
			'level' => (string)utils::ReadParam('level', ''), 'kind' => (string)utils::ReadParam('kind', ''),
		];
		$aFilters['level'] = array_key_exists($aFilters['level'], MetaModel::GetAttributeDef($sClass, $sLevelAttCode)->GetAllowedValues()) ? $aFilters['level'] : '';
		$aFilters['kind'] = array_key_exists($aFilters['kind'], MetaModel::GetAttributeDef($sClass, 'kind_of_measure')->GetAllowedValues()) ? $aFilters['kind'] : '';
		$sOql = "SELECT r FROM $sClass AS r";
		$sWhere = 'r.analysis_id = :a';
		if ($aFilters['instance_id'] > 0) {
			$sOql .= ' JOIN RiskInstance AS i ON r.instance_id = i.id JOIN RiskInstance AS p ON i.parent_id BELOW p.id';
			$sWhere .= ' AND p.id = :i';
		}
		$sWhere .= $aFilters['level'] === '' ? '' : " AND r.$sLevelAttCode = :l";
		$sWhere .= $aFilters['kind'] === '' ? '' : ' AND r.kind_of_measure = :k';

		return [DBObjectSearch::FromOQL_AllData("$sOql WHERE $sWhere"), $aFilters];
	}

	/** @return array<int, string> value => label of a scale, "-1" (not evaluated) first */
	private function Scale(DBObject $oAnalysis, string $sScale): array
	{
		$aValues = [-1 => '-'];
		for ($iValue = (int)$oAnalysis->Get($sScale.'_scale_min'); $iValue <= (int)$oAnalysis->Get($sScale.'_scale_max'); $iValue++) {
			$aValues[$iValue] = (string)$iValue;
		}

		return $aValues;
	}

	private function Values(DBObject $oObject, array $aAttCodes): array
	{
		$aValues = [];
		foreach ($aAttCodes as $sAttCode) {
			$aValues[$sAttCode] = $sAttCode === 'id' ? (int)$oObject->GetKey() : $oObject->Get($sAttCode);
		}

		return $aValues;
	}

	/** The values computed by iTop after a change, and the class of the object they belong to (an impact gives its risk's). */
	private function Computed(DBObject $oObject): array
	{
		if ($oObject instanceof \RiskOperationalRiskImpact) {
			$oObject = Repo::Get('RiskOperationalRisk', $oObject->Get('oprisk_id'));
		} elseif ($oObject instanceof \RiskInstanceConsequence) {
			$oObject = Repo::Get('RiskInstance', $oObject->Get('instance_id'));
		} else {
			$oObject = Repo::Get(get_class($oObject), $oObject->GetKey());
		}

		return $oObject === null ? ['', []] : [get_class($oObject), $this->Values($oObject, self::COMPUTED[get_class($oObject)] ?? [])];
	}

	private function ReadAnalysis(int $iId): ?DBObject
	{
		return $iId > 0 ? MetaModel::GetObject('RiskAnalysis', $iId, false) : null;
	}

	/** An object of the analysis (else an error: ids come from the browser). */
	private function Child(string $sClass, int $iId, int $iAnalysis): DBObject
	{
		$oObject = $iId > 0 ? MetaModel::GetObject($sClass, $iId, false) : null;
		if ($oObject === null || Repo::AnalysisIdOf($oObject) !== $iAnalysis) {
			throw new \InvalidArgumentException(Dict::S('UI:ObjectDoesNotExist'));
		}

		return $oObject;
	}

	private function InstanceOf(int $iAnalysis, int $iInstance): int
	{
		return $iInstance > 0 ? (int)$this->Child('RiskInstance', $iInstance, $iAnalysis)->GetKey() : 0;
	}

	/** Threats assessment: the first change of a threat creates its assessment. */
	private function NewThreatAssessment(string $sClass): ?DBObject
	{
		if ($sClass !== 'RiskThreatAssessment') {
			return null;
		}
		$oAnalysis = $this->ReadAnalysis((int)utils::ReadPostedParam('analysis_id', 0, 'integer'));
		$oThreat = MetaModel::GetObject('RiskThreat', (int)utils::ReadPostedParam('threat_id', 0, 'integer'), false);
		if ($oAnalysis === null || $oThreat === null) {
			return null;
		}

		return Repo::FindOne('SELECT RiskThreatAssessment WHERE analysis_id = :a AND threat_id = :t', ['a' => $oAnalysis->GetKey(), 't' => $oThreat->GetKey()])
			?? MetaModel::NewObject('RiskThreatAssessment', ['analysis_id' => $oAnalysis->GetKey(), 'threat_id' => $oThreat->GetKey()]);
	}

	private function PostedValue(string $sClass, string $sField)
	{
		$oAttDef = MetaModel::GetAttributeDef($sClass, $sField);
		$sValue = (string)utils::ReadPostedParam('value', '', 'raw_data');
		if ($oAttDef instanceof \AttributeEnum) {
			if (!array_key_exists($sValue, $oAttDef->GetAllowedValues())) {
				throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:InvalidValue'));
			}

			return $sValue;
		}
		if ($oAttDef instanceof \AttributeBoolean) {
			return $sValue === '1';
		}
		if ($oAttDef->IsExternalKey() || $oAttDef instanceof \AttributeInteger) {
			if (preg_match('/^-?\d{1,9}$/', $sValue) !== 1) {
				throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:InvalidValue'));
			}

			return (int)$sValue;
		}

		return mb_substr($sValue, 0, 65000);
	}

	/** Choices ticked for a question of the trends questionnaire: ids among those of its question, one at most if single choice. */
	private function PostedChoices(DBObject $oQuestion): \ormLinkSet
	{
		$sValue = (string)utils::ReadPostedParam('value', '', 'raw_data');
		$aWanted = $sValue === '' ? [] : array_unique(explode(',', $sValue));
		$aAllowed = [];
		foreach (Repo::Find('SELECT RiskQuestionChoice WHERE question_id = :q', ['q' => Repo::Int($oQuestion, 'question_id')]) as $oChoice) {
			$aAllowed[] = (string)$oChoice->GetKey();
		}
		if ($oQuestion->Get('type') !== 'choice' || array_diff($aWanted, $aAllowed) !== []
			|| (count($aWanted) > 1 && !$oQuestion->Get('multichoice'))) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:InvalidValue'));
		}
		$oSet = $oQuestion->Get('choices_list');
		$aLinked = [];
		foreach ($oSet as $oLink) {
			$aLinked[(string)$oLink->Get('choice_id')] = $oLink->GetKey();
		}
		foreach (array_diff_key($aLinked, array_flip($aWanted)) as $iLink) {
			$oSet->RemoveItem($iLink);
		}
		foreach (array_diff($aWanted, array_keys($aLinked)) as $sChoice) {
			$oSet->AddItem(MetaModel::NewObject('lnkRiskTrendQuestionToRiskQuestionChoice', ['choice_id' => (int)$sChoice]));
		}

		return $oSet;
	}

	private function CheckWritable(DBObject $oObject, string $sField): void
	{
		$sClass = get_class($oObject);
		$oSet = DBObjectSet::FromObject($oObject);
		$iAction = $oObject->IsNew() ? UR_ACTION_CREATE : UR_ACTION_MODIFY;
		if (UserRights::IsActionAllowed($sClass, $iAction, $oSet) !== UR_ALLOWED_YES
			|| UserRights::IsActionAllowedOnAttribute($sClass, $sField, UR_ACTION_MODIFY, $oSet) !== UR_ALLOWED_YES
			|| ($oObject->GetAttributeFlags($sField) & (OPT_ATT_READONLY | OPT_ATT_SLAVE)) !== 0) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:NotAllowed'));
		}
	}

	private function CanChange(DBObject $oAnalysis, string $sClass, int $iAction = UR_ACTION_MODIFY): bool
	{
		return $oAnalysis->Get('analysis_type') !== 'snapshot' && UserRights::IsActionAllowed($sClass, $iAction) === UR_ALLOWED_YES;
	}

	private function RequireAllowed(string $sClass, int $iAction, ?DBObject $oObject = null): void
	{
		$oSet = $oObject === null ? null : DBObjectSet::FromObject($oObject);
		if (UserRights::IsActionAllowed($sClass, $iAction, $oSet) !== UR_ALLOWED_YES) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:NotAllowed'));
		}
	}

	/** Changes need a POST with the transaction of the page (CSRF); actions use it once. */
	private function CheckPost(bool $bOneTime): void
	{
		if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'
			|| !utils::IsTransactionValid((string)utils::ReadPostedParam('transaction_id', '', 'transaction_id'), $bOneTime)) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:Expired'));
		}
	}

	/** Messages of validation errors are for the user; others are logged and stay generic. */
	private function Message(\Exception $e): string
	{
		if ($e instanceof \InvalidArgumentException || $e instanceof \UnexpectedValueException) {
			return $e->getMessage();
		}
		\IssueLog::Exception('Risk management workspace', $e);

		return Dict::S('RiskMgmt:WS:Error');
	}

	private function Flash(string $sType, string $sMessage): void
	{
		$aMessages = Session::Get(self::FLASH, []);
		$aMessages[] = ['type' => $sType, 'text' => $sMessage];
		Session::Set(self::FLASH, $aMessages);
	}

	private function Redirect(string $sUrl): void
	{
		header('Location: '.$sUrl, true, 303);
		exit;
	}

	private function Url(array $aParams = []): string
	{
		return utils::GetAbsoluteUrlAppRoot().'pages/exec.php?'.http_build_query(array_merge(
			['exec_module' => self::MODULE, 'exec_page' => 'index.php', 'c' => ['menu' => 'RiskManagement:Workspace']], $aParams));
	}

	private function NewUrl(string $sClass, array $aDefaults = []): string
	{
		return utils::GetAbsoluteUrlAppRoot().'pages/UI.php?'.http_build_query(['operation' => 'new', 'class' => $sClass, 'default' => $aDefaults]);
	}

	private function ListUrl(string $sClass): string
	{
		return utils::GetAbsoluteUrlAppRoot().'pages/UI.php?'.http_build_query(['operation' => 'search_oql', 'oql_class' => $sClass, 'oql_clause' => '']);
	}
}
