<?php

namespace ItopRiskManagement\Tests\Unit;

use ItopRiskManagement\Service\MonarcSqlDump;
use PHPUnit\Framework\TestCase;

class MonarcSqlDumpTest extends TestCase
{
	public function testTuplesWithEscapesAndNull(): void
	{
		$aRows = MonarcSqlDump::ParseTuples("(1,'It\\'s; a (test)',NULL,'line\\nbreak'),(2,'',3.5,'back\\\\slash')");
		$this->assertSame([
			['1', "It's; a (test)", null, "line\nbreak"],
			['2', '', '3.5', 'back\\slash'],
		], $aRows);
	}

	public function testParseKeepsOnlyRequestedTablesAndNamesColumns(): void
	{
		$sDump = "-- comment\nINSERT INTO `themes` VALUES (1,NULL,'Thème','Theme','Thema','Thema','2020-01-01');\n"
			."INSERT INTO `threats` VALUES (9,'x;y');\n"
			."INSERT INTO `themes` VALUES (2,NULL,'a','b','c','d');\n";
		$aResult = MonarcSqlDump::Parse($sDump, ['themes']);
		$this->assertSame(['themes'], array_keys($aResult));
		$this->assertCount(2, $aResult['themes']);
		$this->assertSame('1', $aResult['themes'][0]['id']);
		$this->assertSame('Theme', $aResult['themes'][0]['label2']);
		$this->assertSame('b', $aResult['themes'][1]['label2']);
	}

	public function testUnterminatedStatementIsRejected(): void
	{
		$this->expectException(\RuntimeException::class);
		MonarcSqlDump::Parse("INSERT INTO `themes` VALUES (1,'open", ['themes']);
	}

	/** The bundled MONARC dump is complete: every table parses, without malformed rows. */
	public function testBundledDump(): void
	{
		$aResult = MonarcSqlDump::Read(dirname(__DIR__, 2).'/itop-risk-management/data/monarc_data.sql', ['threats', 'vulnerabilities', 'assets', 'amvs', 'measures']);
		$this->assertCount(30, $aResult['threats']);
		$this->assertCount(706, $aResult['vulnerabilities']);
		$this->assertCount(42, $aResult['assets']);
		$this->assertCount(1938, $aResult['amvs']);
		$this->assertCount(528, $aResult['measures']);
		foreach ($aResult['amvs'] as $aAmv) {
			$this->assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', $aAmv['uuid']);
		}
	}
}
