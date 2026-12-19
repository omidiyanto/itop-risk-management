<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use DBObject;
use Dict;
use MetaModel;

/**
 * The deliverables of the MONARC method as Word documents, stored in the analysis (RiskDeliverable):
 * context validation, context modelling, final report, implementation plan, statement of applicability and records of
 * processing activities. The layout is neutral: the document can be completed in Word.
 */
final class DeliverableBuilder
{
	private const LEVEL_FILL = ['low' => 'D6F107', 'medium' => 'FFBC1C', 'high' => 'FD661F'];
	private const DELIVERABLE_FIELDS = ['doc_type', 'name', 'version', 'status', 'classification', 'customer_responsible', 'manager_responsible', 'summary',
		'referential_id', 'record_id'];

	public static function Generate(DBObject $oAnalysis, array $aValues): DBObject
	{
		$iAnalysis = (int)$oAnalysis->GetKey();
		$aTypes = MetaModel::GetAttributeDef('RiskDeliverable', 'doc_type')->GetAllowedValues();
		$aValues = array_intersect_key($aValues, array_flip(self::DELIVERABLE_FIELDS));
		$aValues['doc_type'] = array_key_exists($aValues['doc_type'] ?? '', $aTypes) ? $aValues['doc_type'] : 'final_report';
		$aValues['name'] = trim((string)($aValues['name'] ?? '')) ?: $aTypes[$aValues['doc_type']].' - '.$oAnalysis->Get('name');
		$aValues['version'] = trim((string)($aValues['version'] ?? '')) ?: '1.0';
		$aValues['status'] = ($aValues['status'] ?? '') === 'final' ? 'final' : 'draft';
		$oRecord = Repo::FindOne('SELECT RiskRecord WHERE id = :r AND analysis_id = :a', ['r' => (int)($aValues['record_id'] ?? 0), 'a' => $iAnalysis]);
		$aValues['record_id'] = $oRecord === null ? 0 : (int)$oRecord->GetKey();
		if ($aValues['doc_type'] === 'record' && $oRecord === null) {
			throw new \InvalidArgumentException(Dict::S('RiskMgmt:WS:RecordRequired'));
		}

		$oDoc = new DocxWriter($aValues['name']);
		self::Cover($oDoc, $oAnalysis, $aValues, $aTypes[$aValues['doc_type']]);
		switch ($aValues['doc_type']) {
			case 'context_validation':
				self::ContextValidation($oDoc, $oAnalysis);
				break;
			case 'context_modelling':
				self::ContextModelling($oDoc, $oAnalysis);
				break;
			case 'final_report':
				self::FinalReport($oDoc, $oAnalysis);
				break;
			case 'implementation_plan':
				self::ImplementationPlan($oDoc, $oAnalysis);
				break;
			case 'soa':
				self::Soa($oDoc, $oAnalysis, (int)($aValues['referential_id'] ?? 0));
				break;
			case 'record':
				self::Record($oDoc, $oRecord);
				break;
			case 'all_records':
				foreach (Repo::Find('SELECT RiskRecord WHERE analysis_id = :a', ['a' => $iAnalysis], ['name' => true]) as $oOneRecord) {
					self::Record($oDoc, $oOneRecord);
				}
				break;
		}
		$sFileName = preg_replace('/[^A-Za-z0-9._-]+/', '_', $aValues['name']).'.docx';
		$aValues['analysis_id'] = $iAnalysis;
		$aValues['document'] = new \ormDocument($oDoc->Render(), 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', $sFileName);
		$aValues['generated_at'] = date('Y-m-d H:i:s');

		return Repo::Create('RiskDeliverable', $aValues);
	}

	private static function Cover(DocxWriter $oDoc, DBObject $oAnalysis, array $aValues, string $sType): void
	{
		$oDoc->Heading($aValues['name'])->Paragraph($sType, true)->Fields([
			MetaModel::GetName('RiskAnalysis') => $oAnalysis->Get('name'),
			MetaModel::GetLabel('RiskAnalysis', 'org_id') => $oAnalysis->Get('org_name'),
			MetaModel::GetLabel('RiskDeliverable', 'version') => $aValues['version'],
			MetaModel::GetLabel('RiskDeliverable', 'status') => MetaModel::GetAttributeDef('RiskDeliverable', 'status')->GetValueLabel($aValues['status']),
			MetaModel::GetLabel('RiskDeliverable', 'classification') => $aValues['classification'] ?? '',
			MetaModel::GetLabel('RiskDeliverable', 'customer_responsible') => $aValues['customer_responsible'] ?? '',
			MetaModel::GetLabel('RiskDeliverable', 'manager_responsible') => $aValues['manager_responsible'] ?? '',
			MetaModel::GetLabel('RiskDeliverable', 'generated_at') => date('Y-m-d H:i'),
		]);
		if (trim((string)($aValues['summary'] ?? '')) !== '') {
			$oDoc->Heading(MetaModel::GetLabel('RiskDeliverable', 'summary'), 2)->Paragraph($aValues['summary']);
		}
		$oDoc->PageBreak();
	}

	private static function ContextValidation(DocxWriter $oDoc, DBObject $oAnalysis): void
	{
		$aParams = ['a' => $oAnalysis->GetKey()];
		self::Text($oDoc, $oAnalysis, 'context_analysis');
		self::Text($oDoc, $oAnalysis, 'context_management');
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'team_list'), 2);
		self::List($oDoc, 'SELECT lnkRiskAnalysisToPerson WHERE analysis_id = :a', $aParams,
			['person_id', 'person_email', 'role_position', 'is_risk_owner', 'is_residual_approver', 'is_active']);
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'interested_parties_list'), 2);
		self::List($oDoc, 'SELECT RiskInterestedParty WHERE analysis_id = :a', $aParams, ['stakeholder', 'requirement'], ['position' => true]);

		$oDoc->Heading(Dict::S('RiskMgmt:Doc:EvaluationCriteria'), 2);
		$aTypes = Repo::Find("SELECT RiskImpactType WHERE analysis_id = :a AND is_hidden = 0 AND code NOT IN ('C', 'I', 'A')", $aParams, ['position' => true]);
		$aComments = [];
		foreach (Repo::Find('SELECT RiskScaleComment WHERE analysis_id = :a', $aParams) as $oComment) {
			$aComments[$oComment->Get('scale')][(int)$oComment->Get('impact_type_id')][(int)$oComment->Get('value')] = $oComment->Get('comment');
		}
		$aRows = [];
		for ($iValue = (int)$oAnalysis->Get('impact_scale_min'); $iValue <= (int)$oAnalysis->Get('impact_scale_max'); $iValue++) {
			$aRow = [(string)$iValue];
			foreach ($aTypes as $oType) {
				$aRow[] = (string)($aComments['impact'][(int)$oType->GetKey()][$iValue] ?? '');
			}
			$aRows[] = $aRow;
		}
		$oDoc->Heading(Dict::S('RiskMgmt:Doc:ImpactScale'), 3)->Table(array_merge([''], array_map(fn($o) => $o->Get('name'), $aTypes)), $aRows);
		foreach (['threat', 'vulnerability'] as $sScale) {
			$aRows = [];
			for ($iValue = (int)$oAnalysis->Get($sScale.'_scale_min'); $iValue <= (int)$oAnalysis->Get($sScale.'_scale_max'); $iValue++) {
				$aRows[] = [(string)$iValue, (string)($aComments[$sScale][0][$iValue] ?? '')];
			}
			$oDoc->Heading(Dict::S('RiskMgmt:Doc:'.ucfirst($sScale).'Scale'), 3)->Table(['', MetaModel::GetLabel('RiskScaleComment', 'comment')], $aRows);
		}
		$oDoc->Heading(Dict::S('RiskMgmt:Doc:Thresholds'), 3)->Fields(array_combine(
			array_map(fn($s) => MetaModel::GetLabel('RiskAnalysis', $s), AnalysisService::THRESHOLD_FIELDS),
			array_map(fn($s) => (string)$oAnalysis->Get($s), AnalysisService::THRESHOLD_FIELDS)));

		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'trend_questions_list'), 2);
		self::List($oDoc, 'SELECT RiskTrendQuestion WHERE analysis_id = :a', $aParams, ['name', 'response', 'choices_list'], ['position' => true]);
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'threat_assessments_list'), 2);
		self::List($oDoc, 'SELECT RiskThreatAssessment WHERE analysis_id = :a', $aParams, ['threat_code', 'threat_name', 'qualification', 'trend', 'comment'],
			['threat_code' => true]);
		self::Text($oDoc, $oAnalysis, 'threats_synthesis');
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'interviews_list'), 2);
		self::List($oDoc, 'SELECT RiskInterview WHERE analysis_id = :a', $aParams, ['date', 'service', 'content'], ['date' => true]);
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'triggers_list'), 2);
		self::List($oDoc, 'SELECT RiskReassessmentTrigger WHERE analysis_id = :a', $aParams, ['trigger_type', 'description', 'monitoring_approach', 'is_active'],
			['position' => true]);
	}

	private static function ContextModelling(DocxWriter $oDoc, DBObject $oAnalysis): void
	{
		self::Text($oDoc, $oAnalysis, 'assets_synthesis');
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'instances_list'), 2);
		$aRows = [];
		foreach (self::Tree((int)$oAnalysis->GetKey()) as [$oInstance, $iDepth]) {
			$aRows[] = [str_repeat('    ', $iDepth).$oInstance->Get('name'), self::Value($oInstance, 'asset_type'),
				self::Impact($oInstance, 'confidentiality'), self::Impact($oInstance, 'integrity'), self::Impact($oInstance, 'availability')];
		}
		$oDoc->Table([MetaModel::GetLabel('RiskInstance', 'name'), MetaModel::GetLabel('RiskInstance', 'asset_type'), 'C', 'I', 'A'], $aRows);

		$oDoc->Heading(Dict::S('RiskMgmt:Doc:Consequences'), 2);
		$aRows = [];
		foreach (Repo::Find("SELECT RiskInstanceConsequence WHERE analysis_id = :a AND is_hidden = 0 AND impact_type_code NOT IN ('C', 'I', 'A')"
			." AND (confidentiality >= 0 OR integrity >= 0 OR availability >= 0)", ['a' => $oAnalysis->GetKey()], ['instance_name' => true]) as $oConsequence) {
			$aRows[] = [$oConsequence->Get('instance_name'), $oConsequence->Get('impact_type_name'), self::Impact($oConsequence, 'confidentiality'),
				self::Impact($oConsequence, 'integrity'), self::Impact($oConsequence, 'availability')];
		}
		$oDoc->Table([MetaModel::GetLabel('RiskInstanceConsequence', 'instance_id'), MetaModel::GetLabel('RiskInstanceConsequence', 'impact_type_id'), 'C', 'I', 'A'], $aRows);
	}

	private static function FinalReport(DocxWriter $oDoc, DBObject $oAnalysis): void
	{
		$aParams = ['a' => $oAnalysis->GetKey()];
		$oDoc->Heading(Dict::S('RiskMgmt:Doc:RiskMaps'), 2);
		foreach (CartographyService::Build($oAnalysis) as $sCode => $aMap) {
			$aRows = [];
			foreach ($aMap['impacts'] as $iImpact) {
				$aRow = [(string)$iImpact];
				foreach ($aMap['likelihoods'] as $iLikelihood) {
					$aCell = $aMap['cells'][$iImpact][$iLikelihood];
					$aRow[] = ['text' => $aCell['count'] > 0 ? (string)$aCell['count'] : '', 'fill' => self::LEVEL_FILL[$aCell['level']] ?? 'FFFFFF'];
				}
				$aRows[] = $aRow;
			}
			$oDoc->Heading(Dict::S('RiskMgmt:WS:Map:'.$sCode), 3)
				->Table(array_merge([Dict::S('RiskMgmt:WS:ImpactLikelihood')], array_map('strval', $aMap['likelihoods'])), $aRows)
				->Paragraph(implode('   ', array_map(fn($s, $i) => Dict::S('RiskMgmt:WS:Level:'.$s).': '.$i, array_keys($aMap['totals']), $aMap['totals'])));
		}

		$oDoc->PageBreak()->Heading(MetaModel::GetName('RiskInformationRisk'), 2);
		$aRows = [];
		foreach (Repo::Find('SELECT RiskInformationRisk WHERE analysis_id = :a', $aParams, ['max_risk' => false, 'instance_name' => true]) as $oRisk) {
			$aRows[] = [$oRisk->Get('instance_name'), $oRisk->Get('threat_name'), $oRisk->Get('vulnerability_name'), (string)$oRisk->Get('existing_controls'),
				self::Impact($oRisk, 'risk_confidentiality'), self::Impact($oRisk, 'risk_integrity'), self::Impact($oRisk, 'risk_availability'),
				self::LevelCell($oRisk, 'max_risk', 'current_level'), self::Value($oRisk, 'kind_of_measure'), self::LevelCell($oRisk, 'targeted_risk', 'residual_level')];
		}
		$oDoc->Table(array_map(fn($s) => MetaModel::GetLabel('RiskInformationRisk', $s), ['instance_id', 'threat_id', 'vulnerability_id', 'existing_controls',
			'risk_confidentiality', 'risk_integrity', 'risk_availability', 'max_risk', 'kind_of_measure', 'targeted_risk']), $aRows);

		$oDoc->Heading(MetaModel::GetName('RiskOperationalRisk'), 2);
		$aRows = [];
		foreach (Repo::Find('SELECT RiskOperationalRisk WHERE analysis_id = :a', $aParams, ['net_risk' => false, 'instance_name' => true]) as $oRisk) {
			$aRows[] = [$oRisk->Get('instance_name'), $oRisk->Get('name'), (string)$oRisk->Get('existing_controls'), self::LevelCell($oRisk, 'net_risk', 'net_level'),
				self::Value($oRisk, 'kind_of_measure'), self::LevelCell($oRisk, 'targeted_risk', 'targeted_level')];
		}
		$oDoc->Table(array_map(fn($s) => MetaModel::GetLabel('RiskOperationalRisk', $s), ['instance_id', 'name', 'existing_controls', 'net_risk', 'kind_of_measure',
			'targeted_risk']), $aRows);

		$oDoc->Heading(Dict::S('RiskMgmt:WS:Tab:plan'), 2);
		self::List($oDoc, 'SELECT RiskRecommendation WHERE analysis_id = :a AND position > 0', $aParams,
			['position', 'code', 'description', 'importance', 'responsible_id', 'due_date', 'status'], ['position' => true]);
		$oDoc->Heading(Dict::S('RiskMgmt:WS:Tab:acceptance'), 2);
		foreach (['RiskInformationRisk', 'RiskOperationalRisk'] as $sClass) {
			self::List($oDoc, "SELECT $sClass WHERE analysis_id = :a AND residual_decision != ''", $aParams,
				['friendlyname', 'targeted_risk', 'residual_approver_id', 'residual_decision', 'residual_decided_at', 'residual_justification', 'residual_performed_by']);
		}
	}

	private static function ImplementationPlan(DocxWriter $oDoc, DBObject $oAnalysis): void
	{
		$aParams = ['a' => $oAnalysis->GetKey()];
		$oDoc->Heading(Dict::S('RiskMgmt:WS:Tab:plan'), 2);
		foreach (Repo::Find('SELECT RiskRecommendation WHERE analysis_id = :a AND position > 0', $aParams, ['position' => true]) as $oReco) {
			$oDoc->Heading($oReco->Get('position').'. '.$oReco->Get('code'), 3)->Paragraph((string)$oReco->Get('description'))->Fields([
				MetaModel::GetLabel('RiskRecommendation', 'importance') => self::Value($oReco, 'importance'),
				MetaModel::GetLabel('RiskRecommendation', 'responsible_id') => self::Value($oReco, 'responsible_id'),
				MetaModel::GetLabel('RiskRecommendation', 'due_date') => (string)$oReco->Get('due_date'),
				MetaModel::GetLabel('RiskRecommendation', 'status') => self::Value($oReco, 'status'),
				MetaModel::GetLabel('RiskRecommendation', 'comment') => (string)$oReco->Get('comment'),
			]);
			$aRows = [];
			foreach (RecommendationService::LINK_CLASSES as $sLinkClass => $sRiskClass) {
				foreach (Repo::Find("SELECT $sLinkClass WHERE recommendation_id = :r", ['r' => $oReco->GetKey()]) as $oLink) {
					$oRisk = Repo::Get($sRiskClass, $oLink->Get('risk_id'));
					if ($oRisk !== null) {
						$bInfo = $sRiskClass === 'RiskInformationRisk';
						$aRows[] = [$oRisk->GetName(), (string)$oRisk->Get('existing_controls'),
							self::LevelCell($oRisk, $bInfo ? 'max_risk' : 'net_risk', $bInfo ? 'current_level' : 'net_level'),
							self::LevelCell($oRisk, 'targeted_risk', $bInfo ? 'residual_level' : 'targeted_level'), (string)$oLink->Get('comment_after')];
					}
				}
			}
			$oDoc->Table([MetaModel::GetName('RiskInformationRisk'), MetaModel::GetLabel('RiskInformationRisk', 'existing_controls'),
				MetaModel::GetLabel('RiskInformationRisk', 'max_risk'), MetaModel::GetLabel('RiskInformationRisk', 'targeted_risk'),
				MetaModel::GetLabel('lnkRiskRecommendationToInformationRisk', 'comment_after')], $aRows);
		}
		$oDoc->Heading(MetaModel::GetLabel('RiskAnalysis', 'recommendation_history_list'), 2);
		self::List($oDoc, 'SELECT RiskRecommendationHistory WHERE analysis_id = :a', $aParams, ['validated_at', 'validated_by', 'reco_code', 'risk_instance',
			'risk_threat', 'risk_vulnerability', 'risk_op_description', 'implementation_comment', 'risk_before', 'risk_after'], ['validated_at' => true]);
	}

	private static function Soa(DocxWriter $oDoc, DBObject $oAnalysis, int $iReferential): void
	{
		$aReferentials = Repo::Find('SELECT RiskReferential AS r JOIN lnkRiskAnalysisToRiskReferential AS l ON l.referential_id = r.id WHERE l.analysis_id = :a',
			['a' => $oAnalysis->GetKey()], ['name' => true]);
		foreach ($aReferentials as $oReferential) {
			if ($iReferential > 0 && (int)$oReferential->GetKey() !== $iReferential) {
				continue;
			}
			$oDoc->Heading($oReferential->Get('name'), 2);
			$aSoa = Repo::Find('SELECT RiskSoa WHERE analysis_id = :a AND referential_id = :r', ['a' => $oAnalysis->GetKey(), 'r' => $oReferential->GetKey()]);
			usort($aSoa, fn($a, $b) => strnatcmp($a->Get('measure_code'), $b->Get('measure_code')));
			$aRisks = SoaService::RisksByMeasure((int)$oAnalysis->GetKey(), array_map(fn($o) => (int)$o->Get('measure_id'), $aSoa));
			$aRows = [];
			foreach ($aSoa as $oSoa) {
				$aJustifications = [];
				foreach (['ex', 'lr', 'co', 'br', 'bp', 'rra'] as $sAttCode) {
					if ($oSoa->Get($sAttCode)) {
						$aJustifications[] = MetaModel::GetLabel('RiskSoa', $sAttCode);
					}
				}
				$aMeasureRisks = $aRisks[(int)$oSoa->Get('measure_id')] ?? [];
				$aRows[] = [$oSoa->Get('measure_code'), $oSoa->Get('measure_name'), implode(', ', $aJustifications), (string)$oSoa->Get('remarks'),
					(string)$oSoa->Get('evidences'), (string)$oSoa->Get('actions'), self::Value($oSoa, 'compliance_id'),
					(string)(count($aMeasureRisks['info'] ?? []) + count($aMeasureRisks['op'] ?? []))];
			}
			$oDoc->Table([MetaModel::GetLabel('RiskSoa', 'measure_code'), MetaModel::GetLabel('RiskSoa', 'measure_id'), Dict::S('RiskMgmt:Doc:Applicability'),
				MetaModel::GetLabel('RiskSoa', 'remarks'), MetaModel::GetLabel('RiskSoa', 'evidences'), MetaModel::GetLabel('RiskSoa', 'actions'),
				MetaModel::GetLabel('RiskSoa', 'compliance_id'), Dict::S('RiskMgmt:Doc:LinkedRisks')], $aRows);
		}
	}

	private static function Record(DocxWriter $oDoc, DBObject $oRecord): void
	{
		$aParams = ['r' => $oRecord->GetKey()];
		$oDoc->Heading($oRecord->Get('name'), 2)->Fields(array_combine(
			array_map(fn($s) => MetaModel::GetLabel('RiskRecord', $s), ['controller_id', 'representative_id', 'dpo_id']),
			array_map(fn($s) => self::Value($oRecord, $s), ['controller_id', 'representative_id', 'dpo_id'])));
		self::Text($oDoc, $oRecord, 'purposes');
		self::Text($oDoc, $oRecord, 'security_measures');
		foreach ([
			'joint_controllers_list' => ['SELECT RiskRecordActor AS x JOIN lnkRiskRecordToJointController AS l ON l.actor_id = x.id WHERE l.record_id = :r',
				['name', 'contact']],
			'recipients_list' => ['SELECT RiskRecordRecipient AS x JOIN lnkRiskRecordToRecipient AS l ON l.recipient_id = x.id WHERE l.record_id = :r',
				['name', 'type', 'description']],
			'processors_list' => ['SELECT RiskRecordProcessor AS x JOIN lnkRiskRecordToProcessor AS l ON l.processor_id = x.id WHERE l.record_id = :r',
				['name', 'contact', 'activities', 'security_measures']],
			'personal_data_list' => ['SELECT RiskRecordPersonalData WHERE record_id = :r', ['data_subject', 'data_categories_list', 'description', 'retention_period',
				'retention_period_mode', 'retention_period_description']],
			'transfers_list' => ['SELECT RiskRecordInternationalTransfer WHERE record_id = :r', ['organisation', 'country', 'description', 'documents']],
		] as $sList => [$sOql, $aAttCodes]) {
			$oDoc->Heading(MetaModel::GetLabel('RiskRecord', $sList), 3);
			self::List($oDoc, $sOql, $aParams, $aAttCodes);
		}
	}

	// ------------------------------------------------------------------ helpers

	private static function Text(DocxWriter $oDoc, DBObject $oObject, string $sAttCode): void
	{
		$oDoc->Heading(MetaModel::GetLabel(get_class($oObject), $sAttCode), 2)->Paragraph(trim((string)$oObject->Get($sAttCode)) ?: '-');
	}

	/** A table of objects, with the labels of the data model. */
	private static function List(DocxWriter $oDoc, string $sOql, array $aParams, array $aAttCodes, array $aOrderBy = []): void
	{
		$aObjects = Repo::Find($sOql, $aParams, $aOrderBy);
		$sClass = \DBObjectSearch::FromOQL($sOql)->GetClass();
		$oDoc->Table(array_map(fn($s) => $s === 'friendlyname' ? MetaModel::GetName($sClass) : MetaModel::GetLabel($sClass, $s), $aAttCodes),
			array_map(fn(DBObject $oObject) => array_map(fn($s) => self::Value($oObject, $s), $aAttCodes), $aObjects));
	}

	private static function Value(DBObject $oObject, string $sAttCode): string
	{
		if ($sAttCode === 'friendlyname') {
			return $oObject->GetName();
		}
		$oAttDef = MetaModel::GetAttributeDef(get_class($oObject), $sAttCode);
		if ($oAttDef instanceof \AttributeLinkedSet) {
			$aNames = [];
			foreach ($oObject->Get($sAttCode) as $oLink) {
				$aNames[] = $oAttDef->IsIndirect() ? $oLink->Get($oAttDef->GetExtKeyToRemote().'_friendlyname') : $oLink->GetName();
			}

			return implode(', ', $aNames);
		}
		if ($oAttDef->IsExternalKey()) {
			return empty($oObject->Get($sAttCode)) ? '' : (string)$oObject->Get($sAttCode.'_friendlyname');
		}
		$value = $oObject->Get($sAttCode);
		if ($oAttDef instanceof \AttributeEnum || $oAttDef instanceof \AttributeBoolean) {
			return (string)$oAttDef->GetValueLabel($value);
		}

		return (string)$value;
	}

	private static function Impact(DBObject $oObject, string $sAttCode): string
	{
		$iValue = (int)$oObject->Get($sAttCode);

		return $iValue < 0 ? '' : (string)$iValue;
	}

	private static function LevelCell(DBObject $oRisk, string $sValueAttCode, string $sLevelAttCode): array
	{
		return ['text' => self::Impact($oRisk, $sValueAttCode), 'fill' => self::LEVEL_FILL[$oRisk->Get($sLevelAttCode)] ?? 'FFFFFF'];
	}

	/** @return array<array{0: DBObject, 1: int}> assets in tree order with their depth */
	private static function Tree(int $iAnalysis): array
	{
		$aChildren = [];
		foreach (Repo::Find('SELECT RiskInstance WHERE analysis_id = :a', ['a' => $iAnalysis], ['position' => true]) as $oInstance) {
			$aChildren[(int)$oInstance->Get('parent_id')][] = $oInstance;
		}
		$aTree = [];
		$fVisit = function (int $iParent, int $iDepth) use (&$fVisit, &$aTree, $aChildren): void {
			foreach ($aChildren[$iParent] ?? [] as $oInstance) {
				$aTree[] = [$oInstance, $iDepth];
				$fVisit((int)$oInstance->GetKey(), $iDepth + 1);
			}
		};
		$fVisit(0, 0);

		return $aTree;
	}
}
