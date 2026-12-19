<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

use AttributeDefinition;
use DBObject;
use ItopRiskManagement\Hook\EventListener;
use MetaModel;
use UserRights;

/**
 * Export of an analysis to a file and import of such files (from this or another iTop, or exported by MONARC).
 * The file holds the rows of the analysis and the knowledge base items they use: missing items are created on import.
 */
final class AnalysisTransfer
{
	public const FORMAT = 'itop-risk-management';
	public const VERSION = 1;
	public const MAX_SIZE = 100 * 1024 * 1024;
	private const ENCRYPTED_PREFIX = 'RMENC1:';
	private const PBKDF2_ROUNDS = 310000;
	/** Knowledge base classes an import may create, when the user is allowed to */
	public const CREATABLE = [
		'RiskTheme', 'RiskAsset', 'RiskThreat', 'RiskVulnerability', 'RiskAMV', 'RiskReferential', 'RiskMeasureCategory', 'RiskMeasure',
		'RiskRolfTag', 'RiskRolfRisk', 'RiskObjectCategory', 'RiskObject', 'RiskQuestion', 'RiskQuestionChoice', 'RiskSource',
	];
	/** Classes outside the module: found by their identity, never created */
	private const FOUND_ONLY = ['Person' => 'email', 'FunctionalCI' => 'name'];
	/** Attributes identifying an object across iTop instances, by preference */
	private const IDENTITY = ['uuid', 'code', 'email', 'name'];
	/** Links between knowledge base items a file may bring: made only for items the import created */
	private const KB_LINKS = [
		'lnkRiskObjectToRiskObject', 'lnkRiskRolfRiskToRiskRolfTag', 'lnkRiskMeasureToRiskAMV', 'lnkRiskMeasureToRiskRolfRisk', 'lnkRiskMeasureToRiskMeasure',
	];

	/** @var array<string, array<int, array>> */
	private array $aObjects;
	/** @var array<string, array<int, int>> */
	private array $aIds = [];
	/** @var array<string, array<int, bool>> local objects created by the import */
	private array $aCreated = [];
	/** @var string[] */
	private array $aWarnings = [];

	private function __construct(array $aObjects)
	{
		$this->aObjects = $aObjects;
	}

	public static function Export(DBObject $oAnalysis, string $sPassword = ''): string
	{
		$aRows = AnalysisCopier::Dump((int)$oAnalysis->GetKey());
		unset($aRows['RiskSnapshot']);
		$aObjects = [];
		foreach ($aRows as $sClass => $aClassRows) {
			$aOutside = self::OutsideReferences($sClass);
			$aBlobs = self::BlobColumns($sClass);
			foreach ($aClassRows as $iId => $aRow) {
				foreach ($aOutside as $sColumn => $oAttDef) {
					if ((int)$aRow[$sColumn] > 0) {
						self::Collect($oAttDef->GetTargetClass(), (int)$aRow[$sColumn], $aObjects);
					}
				}
				foreach ($aBlobs as $sColumn) {
					$aRows[$sClass][$iId][$sColumn] = $aRow[$sColumn] === null ? null : base64_encode($aRow[$sColumn]);
				}
			}
		}
		$aAnalysis = array_diff_key(AnalysisCopier::Fields($oAnalysis), array_flip(['org_id', 'model_id', 'manager_id']));
		$sJson = json_encode([
			'format' => self::FORMAT, 'version' => self::VERSION, 'exported_at' => date('c'),
			'analysis' => $aAnalysis, 'objects' => $aObjects, 'rows' => $aRows,
		], JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);

		return $sPassword === '' ? $sJson : self::Encrypt($sJson, $sPassword);
	}

	/**
	 * @return array{0: DBObject, 1: string[]} the new analysis and what could not be imported as is
	 * @throws \InvalidArgumentException when the file cannot be read
	 */
	public static function Import(string $sContent, string $sPassword, int $iOrg, string $sName = ''): array
	{
		$aData = self::Decode($sContent, $sPassword);
		$bMonarc = ($aData['type'] ?? null) === 'anr';
		if ($bMonarc) {
			$aData = MonarcAnalysisReader::Read($aData);
		} elseif (($aData['format'] ?? null) !== self::FORMAT || !is_int($aData['version'] ?? null) || $aData['version'] > self::VERSION) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:ImportFormat'));
		}
		$oImport = new self(self::ArrayOf($aData['objects'] ?? []));
		// Every item of the file, used by the analysis or not, is found or created (a MONARC file brings its whole knowledge base)
		foreach ($oImport->aObjects as $sClass => $aClassObjects) {
			foreach (array_keys(self::ArrayOf($aClassObjects)) as $iFileId) {
				$oImport->Resolve((string)$sClass, (int)$iFileId);
			}
		}
		$aRows = $oImport->Rows(self::ArrayOf($aData['rows'] ?? []));
		$oImport->Links(self::ArrayOf($aData['links'] ?? []));
		$aFields = $oImport->AnalysisFields(self::ArrayOf($aData['analysis'] ?? []));
		$aFields['org_id'] = $iOrg;
		if ($sName !== '') {
			$aFields['name'] = $sName;
		}
		$aSkipped = [];
		$oAnalysis = AnalysisCopier::CreateFromDump($aFields, $aRows, $aSkipped);
		if ($bMonarc) {
			AnalysisService::Complete($oAnalysis);
			AnalysisService::Recompute($oAnalysis);
		}

		return [$oAnalysis, array_merge($bMonarc ? $aData['warnings'] : [], $oImport->aWarnings, $aSkipped)];
	}

	/** @throws \InvalidArgumentException */
	public static function Decode(string $sContent, string $sPassword): array
	{
		if (strlen($sContent) > self::MAX_SIZE) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:ImportTooBig'));
		}
		$sContent = trim($sContent);
		if (str_starts_with($sContent, self::ENCRYPTED_PREFIX)) {
			$sJson = self::Decrypt($sContent, $sPassword);
		} elseif (str_starts_with($sContent, '{')) {
			$sJson = $sContent;
		} else {
			// MONARC encrypts its exports when a password is given
			$sJson = $sPassword === '' ? null : Monarc::Decrypt($sContent, $sPassword);
		}
		if ($sJson === null) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:ImportPassword'));
		}
		try {
			$aData = json_decode($sJson, true, 512, JSON_THROW_ON_ERROR);
		} catch (\JsonException $e) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:ImportFormat'));
		}
		if (!is_array($aData)) {
			throw new \InvalidArgumentException(\Dict::S('RiskMgmt:Error:ImportFormat'));
		}

		return $aData;
	}

	/** Authenticated encryption (AES-256-GCM, key derived from the password with PBKDF2). */
	public static function Encrypt(string $sData, string $sPassword): string
	{
		$sSalt = random_bytes(16);
		$sIv = random_bytes(12);
		$sKey = hash_pbkdf2('sha256', $sPassword, $sSalt, self::PBKDF2_ROUNDS, 32, true);
		$sCipher = openssl_encrypt($sData, 'aes-256-gcm', $sKey, OPENSSL_RAW_DATA, $sIv, $sTag);

		return self::ENCRYPTED_PREFIX.base64_encode($sSalt.$sIv.$sTag.$sCipher);
	}

	public static function Decrypt(string $sData, string $sPassword): ?string
	{
		$sRaw = base64_decode(substr($sData, strlen(self::ENCRYPTED_PREFIX)), true);
		if ($sRaw === false || strlen($sRaw) < 44) {
			return null;
		}
		$sKey = hash_pbkdf2('sha256', $sPassword, substr($sRaw, 0, 16), self::PBKDF2_ROUNDS, 32, true);
		$sJson = openssl_decrypt(substr($sRaw, 44), 'aes-256-gcm', $sKey, OPENSSL_RAW_DATA, substr($sRaw, 16, 12), substr($sRaw, 28, 16));

		return $sJson === false ? null : $sJson;
	}

	/** Adds an object used by the analysis (and the knowledge base items it uses) to the export. */
	private static function Collect(string $sClass, int $iId, array &$aObjects): void
	{
		if (isset($aObjects[$sClass][$iId]) || !self::IsTransferable($sClass)) {
			return;
		}
		$oObject = Repo::Get($sClass, $iId);
		if ($oObject === null) {
			return;
		}
		$aObjects[$sClass][$iId] = [];
		$aValues = [];
		foreach (self::Attributes($sClass) as $sAttCode => $oAttDef) {
			$value = $oObject->Get($sAttCode);
			if ($oAttDef->IsExternalKey()) {
				$value = (int)$value;
				if ($value > 0) {
					self::Collect($oAttDef->GetTargetClass(), $value, $aObjects);
				}
			}
			$aValues[$sAttCode] = $value;
		}
		$aObjects[$sClass][$iId] = $aValues;
	}

	private static function IsTransferable(string $sClass): bool
	{
		return in_array($sClass, self::CREATABLE, true) || isset(self::FOUND_ONLY[$sClass]);
	}

	/** @return AttributeDefinition[] the attributes written to the file */
	private static function Attributes(string $sClass): array
	{
		if (isset(self::FOUND_ONLY[$sClass])) {
			return [self::FOUND_ONLY[$sClass] => MetaModel::GetAttributeDef($sClass, self::FOUND_ONLY[$sClass])];
		}

		return array_filter(MetaModel::ListAttributeDefs($sClass),
			fn(AttributeDefinition $oAttDef) => $oAttDef->IsScalar() && $oAttDef->IsWritable() && !$oAttDef instanceof \AttributeBlob);
	}

	/** Object of the file (by its id in the file) => local id, created if allowed and missing; 0 if not found. */
	private function Resolve(string $sClass, int $iFileId): int
	{
		if (isset($this->aIds[$sClass][$iFileId])) {
			return $this->aIds[$sClass][$iFileId];
		}
		$this->aIds[$sClass][$iFileId] = 0;
		$aFileValues = $this->aObjects[$sClass][$iFileId] ?? null;
		if (!self::IsTransferable($sClass) || !is_array($aFileValues)) {
			return 0;
		}
		$aAttributes = self::Attributes($sClass);
		$aValues = [];
		$aReferences = [];
		foreach ($aFileValues as $sAttCode => $value) {
			$oAttDef = $aAttributes[$sAttCode] ?? null;
			if ($oAttDef === null || !(is_scalar($value) || $value === null)) {
				continue;
			}
			if ($oAttDef->IsExternalKey()) {
				$aReferences[$sAttCode] = (int)$value;
				continue;
			}
			$value = self::CleanValue($oAttDef, $sAttCode, $value);
			if ($value !== false) {
				$aValues[$sAttCode] = $value;
			}
		}
		// An object found by its uuid needs none of the objects it refers to: they are not created
		$oFound = self::Find($sClass, $aValues, true);
		if ($oFound === null) {
			foreach ($aReferences as $sAttCode => $iRefId) {
				$aValues[$sAttCode] = $iRefId > 0 ? $this->Resolve($aAttributes[$sAttCode]->GetTargetClass(), $iRefId) : 0;
			}
			$oFound = self::Find($sClass, $aValues, false);
		}
		if ($oFound !== null) {
			return $this->aIds[$sClass][$iFileId] = (int)$oFound->GetKey();
		}
		$sLabel = $sClass.' '.json_encode(array_intersect_key($aValues, array_flip(self::IDENTITY)), JSON_UNESCAPED_UNICODE);
		if (!in_array($sClass, self::CREATABLE, true) || UserRights::IsActionAllowed($sClass, UR_ACTION_CREATE) !== UR_ALLOWED_YES) {
			$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:NotFound', $sLabel);

			return 0;
		}
		try {
			$oObject = Context::Bulk(fn() => Repo::Create($sClass, $aValues));
		} catch (\Exception $e) {
			$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:NotCreated', $sLabel, $e->getMessage());

			return 0;
		}
		$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:Created', $sLabel);
		$this->aCreated[$sClass][(int)$oObject->GetKey()] = true;

		return $this->aIds[$sClass][$iFileId] = (int)$oObject->GetKey();
	}

	/** Links between knowledge base items of the file, made when an item they link (or their owner item) was created by the import. */
	private function Links(array $aLinks): void
	{
		foreach ($aLinks as $aLink) {
			$sClass = is_array($aLink) ? ($aLink['class'] ?? null) : null;
			if (!in_array($sClass, self::KB_LINKS, true)) {
				continue;
			}
			$sOwner = $aLink['owner'] ?? '';
			$aValues = [];
			$aKeys = [];
			$bNew = false;
			foreach (self::ArrayOf($aLink['values'] ?? []) as $sAttCode => $value) {
				if (!MetaModel::IsValidAttCode($sClass, $sAttCode)) {
					continue 2;
				}
				$oAttDef = MetaModel::GetAttributeDef($sClass, $sAttCode);
				if (!$oAttDef->IsExternalKey()) {
					$value = is_scalar($value) ? self::CleanValue($oAttDef, $sAttCode, $value) : false;
					if ($value !== false) {
						$aValues[$sAttCode] = $value;
					}
					continue;
				}
				$sTarget = $oAttDef->GetTargetClass();
				if (!is_array($value) || ($value[0] ?? null) !== $sTarget || !is_int($value[1] ?? null)) {
					continue 2;
				}
				$iId = $this->Resolve($sTarget, $value[1]);
				if ($iId === 0) {
					continue 2;
				}
				$bNew = $bNew || (isset($this->aCreated[$sTarget][$iId]) && ($sOwner === '' || $sOwner === $sAttCode));
				$aValues[$sAttCode] = $aKeys[$sAttCode] = $iId;
			}
			if (!$bNew || count($aKeys) !== 2) {
				continue;
			}
			[$sKey1, $sKey2] = array_keys($aKeys);
			if (Repo::FindOne("SELECT $sClass WHERE $sKey1 = :k1 AND $sKey2 = :k2", ['k1' => $aKeys[$sKey1], 'k2' => $aKeys[$sKey2]]) !== null) {
				continue;
			}
			try {
				Context::Bulk(fn() => Repo::Create($sClass, $aValues));
			} catch (\Exception $e) {
				$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:NotCreated', $sClass, $e->getMessage());
			}
		}
	}

	/**
	 * The local object with the same identity: by uuid, or else by code, email or name (with the same mandatory references),
	 * or by the reconciliation keys of the class.
	 */
	private static function Find(string $sClass, array $aValues, bool $bByUuid): ?DBObject
	{
		if ($bByUuid) {
			$sUuid = trim((string)($aValues['uuid'] ?? ''));

			return $sUuid === '' ? null : Repo::FindOne("SELECT $sClass WHERE uuid = :uuid", ['uuid' => $sUuid]);
		}
		$aMandatory = [];
		foreach (MetaModel::ListAttributeDefs($sClass) as $sAttCode => $oAttDef) {
			if ($oAttDef->IsExternalKey() && !$oAttDef->IsNullAllowed() && isset($aValues[$sAttCode])) {
				$aMandatory[] = $sAttCode;
			}
		}
		$aSearches = [];
		foreach (array_diff(self::IDENTITY, ['uuid']) as $sAttCode) {
			$aSearches[] = array_merge([$sAttCode], $aMandatory);
		}
		$aSearches[] = MetaModel::GetReconcKeys($sClass);
		foreach ($aSearches as $aAttCodes) {
			$aConditions = [];
			$aParams = [];
			foreach (array_unique($aAttCodes) as $iIndex => $sAttCode) {
				if (!isset($aValues[$sAttCode]) || trim((string)$aValues[$sAttCode]) === '' || (string)$aValues[$sAttCode] === '0') {
					continue 2;
				}
				$aConditions[] = "$sAttCode = :v$iIndex";
				$aParams["v$iIndex"] = (string)$aValues[$sAttCode];
			}
			$oFound = $aConditions === [] ? null : Repo::FindOne("SELECT $sClass WHERE ".implode(' AND ', $aConditions), $aParams);
			if ($oFound !== null) {
				return $oFound;
			}
		}

		return null;
	}

	/** Rows of the file, checked against the data model, with their references to the knowledge base made local. */
	private function Rows(array $aFileRows): array
	{
		$aRows = [];
		foreach (AnalysisCopier::Classes() as $sClass) {
			$aRows[$sClass] = [];
			if ($sClass === 'RiskSnapshot') {
				continue;
			}
			$aColumns = self::Columns($sClass);
			$aOutside = self::OutsideReferences($sClass);
			foreach (self::ArrayOf($aFileRows[$sClass] ?? []) as $iId => $aRow) {
				if (!is_array($aRow) || (int)$iId <= 0) {
					continue;
				}
				$aClean = ['id' => (int)$iId];
				foreach ($aRow as $sColumn => $value) {
					if (!isset($aColumns[$sColumn]) || !(is_scalar($value) || $value === null)) {
						continue;
					}
					if (isset($aOutside[$sColumn])) {
						$value = (int)$value > 0 ? $this->Resolve($aOutside[$sColumn]->GetTargetClass(), (int)$value) : 0;
					}
					$value = self::CleanValue($aColumns[$sColumn], $sColumn, $value);
					if ($value !== false) {
						$aClean[$sColumn] = $value;
					}
				}
				foreach ($aOutside as $sColumn => $oAttDef) {
					if (!$oAttDef->IsNullAllowed() && empty($aClean[$sColumn])) {
						$this->aWarnings[] = \Dict::Format('RiskMgmt:Import:RowSkipped', MetaModel::GetName($sClass), $iId, $oAttDef->GetLabel());
						continue 2;
					}
				}
				$aRows[$sClass][(int)$iId] = $aClean;
			}
		}

		return $aRows;
	}

	private function AnalysisFields(array $aFileValues): array
	{
		$aValues = [];
		foreach (array_diff_key(AnalysisCopier::Fields(MetaModel::NewObject('RiskAnalysis')), array_flip(['org_id', 'model_id', 'manager_id'])) as $sAttCode => $default) {
			if (array_key_exists($sAttCode, $aFileValues) && (is_scalar($aFileValues[$sAttCode]) || $aFileValues[$sAttCode] === null)) {
				$value = self::CleanValue(MetaModel::GetAttributeDef('RiskAnalysis', $sAttCode), $sAttCode, $aFileValues[$sAttCode]);
				if ($value !== false) {
					$aValues[$sAttCode] = $value;
				}
			}
		}
		$aValues['analysis_type'] = ($aValues['analysis_type'] ?? '') === 'model' ? 'model' : 'analysis';
		$aValues['name'] = trim((string)($aValues['name'] ?? '')) === '' ? 'Imported analysis' : $aValues['name'];

		return $aValues;
	}

	/** @return array<string, AttributeDefinition> column => attribute, for the stored attributes of the class */
	private static function Columns(string $sClass): array
	{
		$aColumns = [];
		foreach (MetaModel::ListAttributeDefs($sClass) as $sAttCode => $oAttDef) {
			if ($oAttDef->IsBasedOnDBColumns() && $sAttCode !== 'analysis_id') {
				foreach ($oAttDef->GetSQLExpressions() as $sColumn) {
					$aColumns[$sColumn] = $oAttDef;
				}
			}
		}

		return $aColumns;
	}

	/** @return array<string, AttributeDefinition> column => external key to an object out of the analysis */
	private static function OutsideReferences(string $sClass): array
	{
		$aReferences = [];
		foreach (MetaModel::ListAttributeDefs($sClass) as $sAttCode => $oAttDef) {
			if ($oAttDef->IsExternalKey() && $sAttCode !== 'analysis_id' && !in_array($oAttDef->GetTargetClass(), EventListener::ANALYSIS_CLASSES, true)) {
				$aReferences[$oAttDef->GetSQLExpressions()['']] = $oAttDef;
			}
		}

		return $aReferences;
	}

	/** @return string[] columns holding the content of documents */
	private static function BlobColumns(string $sClass): array
	{
		$aColumns = [];
		foreach (MetaModel::ListAttributeDefs($sClass) as $oAttDef) {
			if ($oAttDef instanceof \AttributeBlob) {
				$aColumns[] = $oAttDef->GetSQLExpressions()['_data'];
			}
		}

		return $aColumns;
	}

	/** @return mixed|false the value to store, false when it does not fit the attribute (the default applies) */
	private static function CleanValue(AttributeDefinition $oAttDef, string $sColumn, $value)
	{
		if ($value === null) {
			return $oAttDef->IsNullAllowed() ? null : false;
		}
		if ($oAttDef instanceof \AttributeBlob) {
			return in_array($sColumn, self::BlobColumns($oAttDef->GetHostClass()), true) ? base64_decode((string)$value, true) : (string)$value;
		}
		if ($oAttDef instanceof \AttributeEnum) {
			return array_key_exists((string)$value, $oAttDef->GetAllowedValues() ?? []) ? (string)$value : false;
		}
		// Before integers: booleans are integer attributes
		if ($oAttDef instanceof \AttributeBoolean) {
			return is_bool($value) || is_numeric($value) ? (int)(bool)$value : false;
		}
		if ($oAttDef->IsExternalKey() || $oAttDef instanceof \AttributeInteger || $oAttDef instanceof \AttributeDecimal) {
			return is_numeric($value) ? $value + 0 : false;
		}
		if ($oAttDef instanceof \AttributeDateTime) {
			if ((string)$value === '') {
				return $oAttDef->IsNullAllowed() ? null : false;
			}

			return preg_match('/^\d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2})?$/', (string)$value) === 1 ? (string)$value : false;
		}
		$iMax = method_exists($oAttDef, 'GetMaxSize') ? (int)$oAttDef->GetMaxSize() : 0;

		return $iMax > 0 ? mb_strcut((string)$value, 0, $iMax) : (string)$value;
	}

	private static function ArrayOf($value): array
	{
		return is_array($value) ? $value : [];
	}
}
