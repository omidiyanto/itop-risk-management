<?php

namespace ItopRiskManagement\Tests\Integration;

use ItopRiskManagement\Service\Repo;

/**
 * The workspace through the web server, as the browser uses it: pages, in-place changes, actions, export and import.
 * ITOP_URL: the iTop as seen from where the tests run (default http://localhost/, from inside the iTop container).
 */
class WorkspaceHttpTest extends ItopTestCase
{
	private static string $sUrl = '';
	private static ?\CurlHandle $oCurl = null;

	public static function setUpBeforeClass(): void
	{
		parent::setUpBeforeClass();
		self::$sUrl = rtrim(getenv('ITOP_URL') ?: 'http://localhost/', '/').'/';
		self::$oCurl = curl_init();
		curl_setopt_array(self::$oCurl, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => '', CURLOPT_TIMEOUT => 300]);
		[$iCode, $sBody] = self::Request('pages/UI.php', ['auth_user' => getenv('ITOP_AUTH_USER'), 'auth_pwd' => getenv('ITOP_AUTH_PWD'), 'loginop' => 'login']);
		if ($iCode !== 200 || str_contains($sBody, 'name="auth_pwd"')) {
			self::markTestSkipped('The iTop web server is not reachable at '.self::$sUrl.' (set ITOP_URL)');
		}
	}

	public static function tearDownAfterClass(): void
	{
		self::$oCurl = null;
		parent::tearDownAfterClass();
	}

	/** @return array{0: int, 1: string, 2: string} status, body, Location header */
	private static function Request(string $sPath, ?array $aPost = null, ?\CurlHandle $oCurl = null): array
	{
		$oCurl ??= self::$oCurl;
		curl_setopt($oCurl, CURLOPT_URL, self::$sUrl.$sPath);
		if ($aPost === null) {
			curl_setopt($oCurl, CURLOPT_HTTPGET, true);
		} else {
			curl_setopt($oCurl, CURLOPT_POSTFIELDS, $aPost);
		}
		$sResponse = (string)curl_exec($oCurl);
		$iHeaderSize = curl_getinfo($oCurl, CURLINFO_HEADER_SIZE);
		preg_match('/^Location: *(\S+)/mi', substr($sResponse, 0, $iHeaderSize), $aLocation);

		return [curl_getinfo($oCurl, CURLINFO_RESPONSE_CODE), substr($sResponse, $iHeaderSize), $aLocation[1] ?? ''];
	}

	private static function Page(array $aParams): string
	{
		return 'pages/exec.php?'.http_build_query(['exec_module' => 'itop-risk-management', 'exec_page' => 'index.php', 'c' => ['menu' => 'RiskManagement:Workspace']] + $aParams);
	}

	private static function Transaction(int $iAnalysis): string
	{
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'cartography']));
		self::assertMatchesRegularExpression('/data-transaction="([^"]+)"/', $sBody);
		preg_match('/data-transaction="([^"]+)"/', $sBody, $aMatch);

		return html_entity_decode($aMatch[1]);
	}

	private function Save(int $iAnalysis, string $sClass, int $iId, string $sField, string $sValue, array $aExtra = [], ?string $sTransaction = null): array
	{
		[$iCode, $sBody] = self::Request(self::Page(['operation' => 'save']), [
			'transaction_id' => $sTransaction ?? self::Transaction($iAnalysis), 'class' => $sClass, 'id' => $iId, 'field' => $sField, 'value' => $sValue,
			'analysis_id' => $iAnalysis] + $aExtra);
		$this->assertSame(200, $iCode);
		$aResult = json_decode($sBody, true);
		$this->assertIsArray($aResult, $sBody);

		return $aResult;
	}

	/** Runs a form action; returns the messages shown on the page it goes back to. */
	private function Action(int $iAnalysis, array $aPost, ?string $sTransaction = null): string
	{
		[$iCode, , $sLocation] = self::Request(self::Page(['operation' => 'action']),
			['transaction_id' => $sTransaction ?? self::Transaction($iAnalysis), 'analysis_id' => $iAnalysis, 'tab' => 'snapshots'] + $aPost);
		$this->assertSame(303, $iCode);
		[, $sBody] = self::Request('pages/exec.php?'.parse_url($sLocation, PHP_URL_QUERY));
		preg_match_all('/class="rm-alert rm-alert-(\w+)">([^<]*)/', $sBody, $aMessages, PREG_SET_ORDER);

		return implode("\n", array_map(fn($a) => $a[1].': '.html_entity_decode($a[2]), $aMessages));
	}

	private static function Fixture(): array
	{
		$oAnalysis = self::NewAnalysis();
		$oRoot = self::Instantiate($oAnalysis, 'Back Office');
		Repo::Update(self::Consequence($oRoot, 'R'), ['confidentiality' => 2]);
		$oRisk = self::RiskOn(self::Child($oRoot, 'IT room'));
		Repo::Update($oRisk, ['vulnerability_rate' => 2]);

		return [(int)$oAnalysis->GetKey(), $oRisk];
	}

	public function testEveryTabIsShown(): void
	{
		[$iAnalysis, $oRisk] = self::Fixture();
		[$iCode, $sBody] = self::Request(self::Page([]));
		$this->assertSame(200, $iCode);
		$this->assertStringContainsString('analysis_id='.$iAnalysis, $sBody, 'the analysis is listed');
		foreach (['method', 'assets', 'risks', 'oprisks', 'threats', 'cartography', 'plan', 'soa', 'acceptance', 'deliverables', 'snapshots'] as $sTab) {
			[$iCode, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => $sTab, 'instance_id' => $oRisk->Get('instance_id')]));
			$this->assertSame(200, $iCode, $sTab);
			$this->assertStringContainsString('<div class="rm-tab">', $sBody, $sTab);
			$this->assertDoesNotMatchRegularExpression('/rm-alert-error|Uncaught|Twig\\\\Error|(Warning|Notice|Deprecated): /', $sBody, $sTab);
		}
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'risks']));
		$this->assertStringContainsString('data-class="RiskInformationRisk" data-id="'.$oRisk->GetKey().'" data-field="threat_rate"', $sBody);
		[$iCode, $sBody] = self::Request(self::Page(['operation' => 'kb', 'c' => ['menu' => 'RiskManagement:KB:Import']]));
		$this->assertSame(200, $iCode);
		$this->assertStringContainsString('name="language"', $sBody);
	}

	public function testValuesAreChangedInPlace(): void
	{
		[$iAnalysis, $oRisk] = self::Fixture();
		$iRisk = (int)$oRisk->GetKey();
		$sTransaction = self::Transaction($iAnalysis);

		$aResult = $this->Save($iAnalysis, 'RiskInformationRisk', $iRisk, 'threat_rate', '3', [], $sTransaction);
		$this->assertTrue($aResult['ok'], json_encode($aResult));
		$this->assertSame(12, (int)$aResult['values']['max_risk'], '2 × 3 × 2, computed by iTop');
		$this->assertSame('medium', $aResult['values']['current_level']);
		$this->assertSame('RiskInformationRisk', $aResult['of'], 'the values are the risk\'s own: its inputs may be updated');
		$aResult = $this->Save($iAnalysis, 'RiskInformationRisk', $iRisk, 'existing_controls', "Badge\n<b>reader</b>", [], $sTransaction);
		$this->assertTrue($aResult['ok'], 'the transaction of the page is kept for the next changes');
		$this->assertSame("Badge\n<b>reader</b>", self::Reload($oRisk)->Get('existing_controls'));

		$aResult = $this->Save($iAnalysis, 'RiskInformationRisk', $iRisk, 'threat_rate', '99', [], $sTransaction);
		$this->assertFalse($aResult['ok'], 'out of scale');
		$this->assertNotEmpty($aResult['errors']);
		$this->assertSame(3, (int)self::Reload($oRisk)->Get('threat_rate'));
		$this->assertFalse($this->Save($iAnalysis, 'RiskInformationRisk', $iRisk, 'max_risk', '1', [], $sTransaction)['ok'], 'computed values cannot be set');
		$this->assertFalse($this->Save($iAnalysis, 'RiskAnalysis', $iAnalysis, 'name', 'x', [], $sTransaction)['ok'], 'only the sheets are editable here');
		$this->assertFalse($this->Save($iAnalysis, 'RiskInformationRisk', $iRisk, 'kind_of_measure', 'bogus', [], $sTransaction)['ok']);
		$aResult = $this->Save($iAnalysis, 'RiskInformationRisk', $iRisk, 'threat_rate', '1', [], 'forged');
		$this->assertSame([\Dict::S('RiskMgmt:WS:Expired')], $aResult['errors'], 'no change without the transaction of a page');
		$this->assertSame(3, (int)self::Reload($oRisk)->Get('threat_rate'));

		// The first change of a threat creates its assessment, the next ones update it
		$aThreat = ['threat_id' => $oRisk->Get('threat_id')];
		$aResult = $this->Save($iAnalysis, 'RiskThreatAssessment', 0, 'comment', 'Seen twice last year', $aThreat, $sTransaction);
		$this->assertTrue($aResult['ok'], json_encode($aResult));
		$aAgain = $this->Save($iAnalysis, 'RiskThreatAssessment', 0, 'trend', 'increasing', $aThreat, $sTransaction);
		$this->assertSame($aResult['id'], $aAgain['id']);
		$this->assertSame(1, Repo::Count('SELECT RiskThreatAssessment WHERE analysis_id = :a', ['a' => $iAnalysis]));

		$oSoa = Repo::FindOne('SELECT RiskSoa WHERE analysis_id = :a', ['a' => $iAnalysis]);
		$this->assertTrue($this->Save($iAnalysis, 'RiskSoa', (int)$oSoa->GetKey(), 'lr', '1', [], $sTransaction)['ok']);
		$this->assertSame(true, (bool)self::Reload($oSoa)->Get('lr'));

		// Method: steps, context texts and trends questionnaire
		$this->assertTrue($this->Save($iAnalysis, 'RiskAnalysis', $iAnalysis, 'init_anr_context', '1', [], $sTransaction)['ok']);
		$this->assertTrue($this->Save($iAnalysis, 'RiskAnalysis', $iAnalysis, 'context_analysis', 'Scope: <all> sites', [], $sTransaction)['ok']);
		$oAnalysis = Repo::Get('RiskAnalysis', $iAnalysis);
		$this->assertSame([true, 'Scope: <all> sites'], [(bool)$oAnalysis->Get('init_anr_context'), $oAnalysis->Get('context_analysis')]);
		$oQuestion = Repo::FindOne("SELECT RiskTrendQuestion WHERE analysis_id = :a AND type = 'text'", ['a' => $iAnalysis]);
		$this->assertTrue($this->Save($iAnalysis, 'RiskTrendQuestion', (int)$oQuestion->GetKey(), 'response', 'Yes', [], $sTransaction)['ok']);
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'method']));
		$this->assertStringContainsString('data-field="init_anr_context" checked', $sBody);
		$this->assertStringContainsString('Scope: &lt;all&gt; sites</textarea>', $sBody);
		$this->assertFalse($this->Save($iAnalysis, 'RiskAnalysis', $iAnalysis, 'org_id', '1', [], $sTransaction)['ok']);

		// A multiple choice question is answered with the ids of its own choices
		$oChoiceQuestion = Repo::FindOne("SELECT RiskTrendQuestion WHERE analysis_id = :a AND type = 'choice' AND question_id != 0", ['a' => $iAnalysis]);
		$aChoices = array_map(fn($o) => (string)$o->GetKey(), Repo::Find('SELECT RiskQuestionChoice WHERE question_id = :q', ['q' => $oChoiceQuestion->Get('question_id')]));
		$this->assertGreaterThanOrEqual(2, count($aChoices));
		$iChoiceQuestion = (int)$oChoiceQuestion->GetKey();
		$this->assertTrue($this->Save($iAnalysis, 'RiskTrendQuestion', $iChoiceQuestion, 'choices_list', $aChoices[0].','.$aChoices[1], [], $sTransaction)['ok']);
		$this->assertTrue($this->Save($iAnalysis, 'RiskTrendQuestion', $iChoiceQuestion, 'choices_list', $aChoices[1], [], $sTransaction)['ok']);
		$sLinks = 'SELECT lnkRiskTrendQuestionToRiskQuestionChoice WHERE trend_question_id = :q';
		$this->assertSame([$aChoices[1]], array_map(fn($o) => (string)$o->Get('choice_id'), Repo::Find($sLinks, ['q' => $iChoiceQuestion])));
		$oOther = Repo::FindOne('SELECT RiskQuestionChoice WHERE question_id != :q', ['q' => $oChoiceQuestion->Get('question_id')]);
		foreach (array_filter([$oOther ? (string)$oOther->GetKey() : null, '99999999', '1 OR 1=1']) as $sBad) {
			$this->assertFalse($this->Save($iAnalysis, 'RiskTrendQuestion', $iChoiceQuestion, 'choices_list', $sBad, [], $sTransaction)['ok'], $sBad);
		}
		$this->assertSame(1, Repo::Count($sLinks, ['q' => $iChoiceQuestion]), 'a refused answer changes nothing');
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'method']));
		$this->assertStringContainsString('data-choices data-class="RiskTrendQuestion" data-id="'.$iChoiceQuestion.'"', $sBody);
		$this->assertStringContainsString('value="'.$aChoices[1].'" checked', $sBody);
		$this->assertTrue($this->Save($iAnalysis, 'RiskTrendQuestion', $iChoiceQuestion, 'choices_list', '', [], $sTransaction)['ok']);
		$this->assertSame(0, Repo::Count($sLinks, ['q' => $iChoiceQuestion]));

		// A consequence gives back its asset's impacts: named like the consequence's own inputs, which must keep their values
		$oConsequence = Repo::FindOne('SELECT RiskInstanceConsequence WHERE instance_id = :i', ['i' => $oRisk->Get('instance_id')]);
		$aResult = $this->Save($iAnalysis, 'RiskInstanceConsequence', (int)$oConsequence->GetKey(), 'availability', '4', [], $sTransaction);
		$this->assertTrue($aResult['ok'], json_encode($aResult));
		$this->assertSame(['RiskInstance', 4], [$aResult['of'], (int)$aResult['values']['availability']]);
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'assets', 'instance_id' => $oRisk->Get('instance_id')]));
		$this->assertStringContainsString('id="rm-asset-tree"', $sBody, 'the tree read again after a change of consequence');
		$this->assertStringContainsString('data-refresh="#rm-asset-tree"', $sBody);
	}

	public function testActionsUseTheirTransactionOnce(): void
	{
		[$iAnalysis] = self::Fixture();
		$sTransaction = self::Transaction($iAnalysis);
		$sMessages = $this->Action($iAnalysis, ['action' => 'deliverable', 'doc_type' => 'final_report', 'version' => '2.0'], $sTransaction);
		$this->assertStringContainsString('ok: ', $sMessages);
		$this->assertSame(1, Repo::Count('SELECT RiskDeliverable WHERE analysis_id = :a', ['a' => $iAnalysis]));
		$sMessages = $this->Action($iAnalysis, ['action' => 'deliverable', 'doc_type' => 'final_report'], $sTransaction);
		$this->assertStringContainsString(\Dict::S('RiskMgmt:WS:Expired'), $sMessages, 'a replayed form is refused');
		$this->assertSame(1, Repo::Count('SELECT RiskDeliverable WHERE analysis_id = :a', ['a' => $iAnalysis]));

		$this->assertStringContainsString(\Dict::S('RiskMgmt:WS:UnknownAction'), $this->Action($iAnalysis, ['action' => 'drop_tables']));
		$this->Action($iAnalysis, ['action' => 'snapshot', 'comment' => 'Before treatment']);
		$this->assertSame(1, Repo::Count('SELECT RiskSnapshot WHERE analysis_id = :a', ['a' => $iAnalysis]));

		// Objects of another analysis cannot be reached through this one
		[$iOther, $oOtherRisk] = self::Fixture();
		$sMessages = $this->Action($iAnalysis, ['action' => 'decision', 'risk_class' => 'RiskInformationRisk', 'risk_id' => $oOtherRisk->GetKey(),
			'decision' => 'accepted', 'justification' => 'x']);
		$this->assertStringContainsString('error: ', $sMessages);
		$this->assertSame('', (string)self::Reload($oOtherRisk)->Get('residual_decision'));
		$this->assertSame(0, Repo::Count('SELECT RiskSnapshot WHERE analysis_id = :a', ['a' => $iOther]));
	}

	public function testChangeFromTheTreatmentPlan(): void
	{
		if (!\ItopRiskManagement\Service\RecommendationService::HasChanges()) {
			$this->markTestSkipped('Change Management bridge not installed');
		}
		[$iAnalysis, $oRisk] = self::Fixture();
		$oReco = self::Create('RiskRecommendation', ['analysis_id' => $iAnalysis, 'code' => 'HTTP1', 'description' => 'Patch servers']);
		self::Create('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco->GetKey(), 'risk_id' => $oRisk->GetKey()]);
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'plan']));
		$this->assertStringContainsString('value="reco_change"', $sBody);

		$sMessages = $this->Action($iAnalysis, ['action' => 'reco_change', 'tab' => 'plan', 'recommendation_id' => $oReco->GetKey()]);
		$oChange = \ItopRiskManagement\Service\Repo::Get('Change', self::Reload($oReco)->Get('change_id'));
		$this->assertNotNull($oChange, $sMessages);
		try {
			$this->assertStringContainsString('ok: '.\Dict::Format('RiskMgmt:WS:ChangeCreated', $oChange->Get('ref')), $sMessages);
			[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'plan']));
			$this->assertStringContainsString('>'.$oChange->Get('ref').'</a>', $sBody);
			$this->assertStringNotContainsString('value="reco_change"', $sBody);
			$this->assertStringContainsString('error: ', $this->Action($iAnalysis, ['action' => 'reco_change', 'recommendation_id' => $oReco->GetKey()]));
		} finally {
			$oChange->DBDelete();
		}
	}

	public function testExportThenImport(): void
	{
		[$iAnalysis] = self::Fixture();
		[$iCode, $sFile] = self::Request(self::Page(['operation' => 'export']), ['transaction_id' => self::Transaction($iAnalysis), 'analysis_id' => $iAnalysis,
			'password' => '']);
		$this->assertSame(200, $iCode);
		$this->assertSame('itop-risk-management', json_decode($sFile, true)['format'] ?? null);

		[, $sChooser] = self::Request(self::Page([]));
		preg_match('/name="transaction_id" value="([^"]+)"/', $sChooser, $aMatch);
		[$iCode, , $sLocation] = self::Request(self::Page(['operation' => 'action']), ['transaction_id' => html_entity_decode($aMatch[1]), 'action' => 'import',
			'org_id' => static::$iOrgId, 'name' => 'Imported over HTTP', 'password' => '', 'file' => new \CURLStringFile($sFile, 'analysis.json', 'application/json')]);
		$this->assertSame(303, $iCode);
		$oImported = Repo::FindOne('SELECT RiskAnalysis WHERE org_id = :o AND name = :n', ['o' => static::$iOrgId, 'n' => 'Imported over HTTP']);
		$this->assertNotNull($oImported);
		$this->assertStringContainsString('analysis_id='.$oImported->GetKey(), $sLocation);
		$this->assertSame(Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a', ['a' => $iAnalysis]),
			Repo::Count('SELECT RiskInformationRisk WHERE analysis_id = :a', ['a' => $oImported->GetKey()]));
	}

	public function testDecisionOnBehalfIsShown(): void
	{
		[$iAnalysis, $oRisk] = self::Fixture();
		$oApprover = self::Create('Person', ['name' => 'Approver', 'first_name' => 'Test', 'org_id' => static::$iOrgId]);
		self::Create('lnkRiskAnalysisToPerson', ['analysis_id' => $iAnalysis, 'person_id' => $oApprover->GetKey(), 'is_residual_approver' => 1, 'is_active' => 1]);
		Repo::Update($oRisk, ['residual_approver_id' => $oApprover->GetKey()]);
		$sMessages = $this->Action($iAnalysis, ['action' => 'decision', 'risk_class' => 'RiskInformationRisk', 'risk_id' => $oRisk->GetKey(),
			'decision' => 'accepted', 'justification' => 'Signed minutes MR-1']);
		$this->assertStringContainsString('ok: '.\Dict::S('RiskMgmt:WS:DecisionRecorded'), $sMessages);
		[, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'acceptance']));
		$this->assertStringContainsString('Signed minutes MR-1', $sBody);
		$this->assertStringContainsString(\Dict::S('RiskMgmt:WS:OnBehalf'), $sBody, 'the approver has no account: auditors must see who recorded it for them');
	}

	public function testAuditorOnlyReads(): void
	{
		[$iAnalysis, $oRisk] = self::Fixture();
		$sPassword = 'Aa1!'.bin2hex(random_bytes(12));
		$oPerson = self::Create('Person', ['name' => 'Auditor', 'first_name' => 'Test', 'org_id' => static::$iOrgId]);
		$oUser = \MetaModel::NewObject('UserLocal', ['login' => 'riskmgmt-auditor-'.uniqid(), 'password' => $sPassword, 'language' => 'EN US',
			'contactid' => $oPerson->GetKey()]);
		$oProfiles = $oUser->Get('profile_list');
		$oProfiles->AddItem(\MetaModel::NewObject('URP_UserProfile', ['profileid' => Repo::FindOne("SELECT URP_Profiles WHERE name = 'Risk Auditor'")->GetKey()]));
		$oUser->Set('profile_list', $oProfiles);
		$oUser->DBInsert();
		$oAdmin = self::$oCurl;
		self::$oCurl = curl_init();
		curl_setopt_array(self::$oCurl, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => '', CURLOPT_TIMEOUT => 300]);
		try {
			[, $sBody] = self::Request('pages/UI.php', ['auth_user' => $oUser->Get('login'), 'auth_pwd' => $sPassword, 'loginop' => 'login']);
			$this->assertStringNotContainsString('name="auth_pwd"', $sBody, 'logged in');
			foreach (['method', 'assets', 'risks', 'oprisks', 'threats', 'cartography', 'plan', 'soa', 'acceptance', 'deliverables', 'snapshots'] as $sTab) {
				[$iCode, $sBody] = self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => $sTab, 'instance_id' => $oRisk->Get('instance_id')]));
				$this->assertSame(200, $iCode, $sTab);
				$this->assertStringContainsString('<div class="rm-tab">', $sBody, $sTab);
				$this->assertDoesNotMatchRegularExpression('/<(select|input|textarea|fieldset)(?![^>]*\bdisabled\b)[^>]*data-field=/', $sBody, "$sTab: fields are read-only");
				$this->assertDoesNotMatchRegularExpression('/name="action" value="(?!export")/', $sBody, "$sTab: only the export form");
			}
			$this->assertStringContainsString('data-id="'.$oRisk->GetKey().'" data-field="vulnerability_rate"',
				self::Request(self::Page(['analysis_id' => $iAnalysis, 'tab' => 'risks']))[1], 'the risk sheet is shown');

			$aResult = $this->Save($iAnalysis, 'RiskInformationRisk', (int)$oRisk->GetKey(), 'vulnerability_rate', '4');
			$this->assertSame(['ok' => false, 'errors' => [\Dict::S('RiskMgmt:WS:NotAllowed')]], $aResult);
			$this->assertSame(2, (int)self::Reload($oRisk)->Get('vulnerability_rate'), 'unchanged');
			$this->assertStringContainsString('error: '.\Dict::S('RiskMgmt:WS:NotAllowed'), $this->Action($iAnalysis, ['action' => 'snapshot', 'comment' => 'auditor']));
			$this->assertSame(0, Repo::Count('SELECT RiskSnapshot WHERE analysis_id = :a', ['a' => $iAnalysis]));

			[$iCode, $sFile] = self::Request(self::Page(['operation' => 'export']), ['transaction_id' => self::Transaction($iAnalysis), 'analysis_id' => $iAnalysis,
				'password' => '']);
			$this->assertSame(200, $iCode);
			$this->assertSame('itop-risk-management', json_decode($sFile, true)['format'] ?? null, 'auditors take a copy of the evidence');
		} finally {
			self::$oCurl = $oAdmin;
			$oUser->DBDelete();
		}
	}

	public function testLoginIsRequired(): void
	{
		$oAnonymous = curl_init();
		curl_setopt_array($oAnonymous, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true]);
		[, $sBody] = self::Request(self::Page([]), null, $oAnonymous);
		$this->assertStringNotContainsString('rm-ws', $sBody);
		[, $sBody] = self::Request(self::Page(['operation' => 'save']), ['class' => 'RiskSoa', 'id' => 1, 'field' => 'lr', 'value' => '1'], $oAnonymous);
		$this->assertNull(json_decode($sBody, true), 'no answer of the workspace without login');
	}
}
