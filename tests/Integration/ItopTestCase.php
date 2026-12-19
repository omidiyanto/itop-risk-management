<?php

namespace ItopRiskManagement\Tests\Integration;

use DBObject;
use ItopRiskManagement\Service\Repo;
use MetaModel;
use PHPUnit\Framework\TestCase;

/**
 * Runs inside iTop with the imported knowledge base. Each test class works in its own organization, deleted afterwards
 * with everything created in it. Knowledge base items created by a test are deleted by that test.
 */
abstract class ItopTestCase extends TestCase
{
	protected static int $iOrgId = 0;

	public static function setUpBeforeClass(): void
	{
		if (!defined('RISKMGMT_TESTS_WITH_ITOP')) {
			self::markTestSkipped('Needs iTop: run tests/run-tests.sh with ITOP_AUTH_USER and ITOP_AUTH_PWD');
		}
		if (Repo::Count('SELECT RiskAMV') === 0) {
			self::markTestSkipped('Import the knowledge base first (cli/import-kb.php)');
		}
		\CMDBObject::SetTrackInfo('Risk management tests');
		static::$iOrgId = (int)self::Create('Organization', ['name' => 'RiskMgmt test '.substr(strrchr(static::class, '\\'), 1).' '.uniqid()])->GetKey();
	}

	public static function tearDownAfterClass(): void
	{
		if (static::$iOrgId === 0) {
			return;
		}
		foreach (Repo::Find('SELECT RiskAnalysis WHERE org_id = :o', ['o' => static::$iOrgId]) as $oAnalysis) {
			$oAnalysis->DBDelete();
		}
		foreach (Repo::Find('SELECT Person WHERE org_id = :o', ['o' => static::$iOrgId]) as $oPerson) {
			$oPerson->DBDelete();
		}
		Repo::Get('Organization', static::$iOrgId)?->DBDelete();
		static::$iOrgId = 0;
	}

	protected static function Create(string $sClass, array $aValues): DBObject
	{
		$oObject = MetaModel::NewObject($sClass, $aValues);
		$oObject->DBInsert();

		return $oObject;
	}

	protected static function Reload(DBObject $oObject): DBObject
	{
		return MetaModel::GetObject(get_class($oObject), $oObject->GetKey(), true, true);
	}

	protected static function NewAnalysis(array $aValues = []): DBObject
	{
		$oModel = Repo::FindOne("SELECT RiskAnalysis WHERE analysis_type = 'model' AND name = 'Blank model'");

		return self::Create('RiskAnalysis', $aValues + ['name' => 'Test analysis '.uniqid(), 'org_id' => static::$iOrgId, 'model_id' => $oModel->GetKey()]);
	}

	/** Places a library object in the analysis (as the user does from the library). */
	protected static function Instantiate(DBObject $oAnalysis, string $sObjectName, ?DBObject $oParent = null): DBObject
	{
		$oObject = Repo::FindOne('SELECT RiskObject WHERE name = :n', ['n' => $sObjectName]);

		return self::Create('RiskInstance', [
			'analysis_id' => $oAnalysis->GetKey(), 'object_id' => $oObject->GetKey(), 'parent_id' => $oParent === null ? 0 : $oParent->GetKey(),
		]);
	}

	protected static function Child(DBObject $oParent, string $sName): DBObject
	{
		return Repo::FindOne('SELECT RiskInstance WHERE parent_id = :p AND name = :n', ['p' => $oParent->GetKey(), 'n' => $sName]);
	}

	/** A risk of the asset whose threat affects the criterion. */
	protected static function RiskOn(DBObject $oInstance, string $sCriterion = 'confidentiality'): DBObject
	{
		return Repo::FindOne("SELECT r FROM RiskInformationRisk AS r JOIN RiskThreat AS t ON r.threat_id = t.id WHERE r.instance_id = :i AND t.$sCriterion = 1",
			['i' => $oInstance->GetKey()]);
	}

	protected static function Consequence(DBObject $oInstance, string $sImpactCode): DBObject
	{
		return Repo::FindOne('SELECT c FROM RiskInstanceConsequence AS c JOIN RiskImpactType AS t ON c.impact_type_id = t.id WHERE c.instance_id = :i AND t.code = :code',
			['i' => $oInstance->GetKey(), 'code' => $sImpactCode]);
	}

	/** The save must be refused with the given dictionary message. */
	protected function assertRefused(string $sDictKey, callable $fAction): void
	{
		try {
			$fAction();
		} catch (\CoreCannotSaveObjectException|\DeleteException $e) {
			$sIssues = $e instanceof \CoreCannotSaveObjectException ? implode(' ', $e->getIssues()) : (string)($e->getContextData()['issues'] ?? $e->getMessage());
			$this->assertStringContainsString(explode('%', \Dict::S($sDictKey))[0], $sIssues);

			return;
		}
		$this->fail("Expected the refusal $sDictKey");
	}
}
