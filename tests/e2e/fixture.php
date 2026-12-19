<?php
/**
 * Data of the browser tests (tests/e2e), run by them in the iTop container with ITOP_AUTH_USER/ITOP_AUTH_PWD:
 *   php fixture.php create         a new organization and its analysis: their ids, as JSON
 *   php fixture.php delete <org>   that organization and everything created in it
 *
 * @license http://opensource.org/licenses/AGPL-3.0
 */

use ItopRiskManagement\Service\Repo;

require dirname(__DIR__).'/bootstrap.php';

const ORG_PREFIX = 'RiskMgmt browser test ';

if (!defined('RISKMGMT_TESTS_WITH_ITOP')) {
	fwrite(STDERR, "Needs iTop and an administrator in ITOP_AUTH_USER/ITOP_AUTH_PWD\n");
	exit(1);
}
CMDBObject::SetTrackInfo('Risk management browser tests');

function NewObject(string $sClass, array $aValues): DBObject
{
	$oObject = MetaModel::NewObject($sClass, $aValues);
	$oObject->DBInsert();

	return $oObject;
}

function Instantiate(DBObject $oAnalysis, string $sObjectName): DBObject
{
	$oObject = Repo::FindOne('SELECT RiskObject WHERE name = :n', ['n' => $sObjectName]);

	return NewObject('RiskInstance', ['analysis_id' => $oAnalysis->GetKey(), 'object_id' => $oObject->GetKey()]);
}

switch ($argv[1] ?? '') {
	case 'create':
		$oOrg = NewObject('Organization', ['name' => ORG_PREFIX.uniqid()]);
		$oModel = Repo::FindOne("SELECT RiskAnalysis WHERE analysis_type = 'model' AND name = 'Blank model'");
		$oAnalysis = NewObject('RiskAnalysis', ['name' => 'Browser test analysis', 'org_id' => $oOrg->GetKey(), 'model_id' => $oModel->GetKey()]);
		$oRoot = Instantiate($oAnalysis, 'Back Office');
		Instantiate($oAnalysis, 'Rights of the data subject');
		$oReputation = Repo::FindOne('SELECT c FROM RiskInstanceConsequence AS c JOIN RiskImpactType AS t ON c.impact_type_id = t.id WHERE c.instance_id = :i AND t.code = :c',
			['i' => $oRoot->GetKey(), 'c' => 'R']);
		Repo::Update($oReputation, ['confidentiality' => 2]);
		// The primary asset has no risk: a risk of its IT room, whose threat affects confidentiality, inherits its impact
		$oRoom = Repo::FindOne('SELECT RiskInstance WHERE parent_id = :p AND name = :n', ['p' => $oRoot->GetKey(), 'n' => 'IT room']);
		$oRisk = Repo::FindOne('SELECT r FROM RiskInformationRisk AS r JOIN RiskThreat AS t ON r.threat_id = t.id WHERE r.instance_id = :i AND t.confidentiality = 1',
			['i' => $oRoom->GetKey()]);
		$oReco = NewObject('RiskRecommendation', ['analysis_id' => $oAnalysis->GetKey(), 'code' => 'E2E1', 'description' => 'Badge readers on the IT room']);
		NewObject('lnkRiskRecommendationToInformationRisk', ['recommendation_id' => $oReco->GetKey(), 'risk_id' => $oRisk->GetKey()]);
		echo json_encode([
			'org' => (int)$oOrg->GetKey(), 'analysis' => (int)$oAnalysis->GetKey(), 'root' => (int)$oRoot->GetKey(), 'room' => (int)$oRoom->GetKey(),
			'risk' => (int)$oRisk->GetKey(),
			'recommendation' => (int)$oReco->GetKey(), 'changes' => MetaModel::IsValidAttCode('RiskRecommendation', 'change_id'),
		]), "\n";
		break;

	case 'delete':
		$oOrg = Repo::Get('Organization', (int)($argv[2] ?? 0));
		// Only an organization of these tests: the id comes from the command line
		if ($oOrg === null || !str_starts_with($oOrg->Get('name'), ORG_PREFIX)) {
			fwrite(STDERR, "Not an organization of the browser tests\n");
			exit(1);
		}
		$aOrg = ['o' => $oOrg->GetKey()];
		// Changes made from the treatment plan first: they keep the organization
		foreach (MetaModel::IsValidClass('Change') ? Repo::Find('SELECT Change WHERE org_id = :o', $aOrg) : [] as $oChange) {
			$oChange->DBDelete();
		}
		foreach (Repo::Find('SELECT RiskAnalysis WHERE org_id = :o', $aOrg) as $oAnalysis) {
			$oAnalysis->DBDelete();
		}
		$oOrg->DBDelete();
		echo json_encode(['deleted' => (int)$aOrg['o']]), "\n";
		break;

	default:
		fwrite(STDERR, "Usage: php fixture.php create | delete <organization id>\n");
		exit(1);
}
