<?php

namespace ItopRiskManagement\Tests\Unit;

use ItopRiskManagement\Service\CartographyService;
use ItopRiskManagement\Service\DocxWriter;
use PHPUnit\Framework\TestCase;

class DocxWriterTest extends TestCase
{
	/** @return array<string, string> the parts of a docx */
	public static function Parts(string $sDocx): array
	{
		$sFile = tempnam(sys_get_temp_dir(), 'docxtest');
		file_put_contents($sFile, $sDocx);
		$oZip = new \ZipArchive();
		self::assertTrue($oZip->open($sFile) === true, 'a zip file');
		$aParts = [];
		for ($i = 0; $i < $oZip->numFiles; $i++) {
			$aParts[$oZip->getNameIndex($i)] = $oZip->getFromIndex($i);
		}
		$oZip->close();
		unlink($sFile);
		foreach ($aParts as $sName => $sXml) {
			$oDom = new \DOMDocument();
			self::assertTrue(@$oDom->loadXML($sXml), "$sName is well-formed XML");
		}

		return $aParts;
	}

	public function testDocumentIsAValidWordPackage(): void
	{
		$sDocx = (new DocxWriter('Report <1>'))
			->Heading('Title & "quotes"')
			->Paragraph("Line 1\nLine 2 \x07bell", true)
			->Fields(['Label' => 'Value'])
			->Table(['A', 'B'], [['x', ['text' => 'high', 'fill' => 'FD661F']], ['<script>', ['text' => 'bad', 'fill' => '"/><w:evil/>']]])
			->Table(['Empty'], [])
			->PageBreak()
			->Render();

		$aParts = self::Parts($sDocx);
		foreach (['[Content_Types].xml', '_rels/.rels', 'word/document.xml', 'word/styles.xml', 'word/_rels/document.xml.rels', 'docProps/core.xml'] as $sPart) {
			$this->assertArrayHasKey($sPart, $aParts);
		}
		$sBody = $aParts['word/document.xml'];
		$this->assertStringContainsString('Title &amp; &quot;quotes&quot;', $sBody);
		$this->assertStringContainsString('Line 1</w:t><w:br/><w:t xml:space="preserve">Line 2 bell', $sBody, 'line breaks kept, control characters removed');
		$this->assertStringContainsString('&lt;script&gt;', $sBody);
		$this->assertStringContainsString('w:fill="FD661F"', $sBody);
		$this->assertStringNotContainsString('w:evil', $sBody, 'colours are validated');
		$this->assertStringContainsString('<w:br w:type="page"/>', $sBody);
		$this->assertStringContainsString('Report &lt;1&gt;', $aParts['docProps/core.xml']);
	}

	public function testRiskMapCountsAndLevels(): void
	{
		$aMap = CartographyService::Map([3, 2], [1, 2, 4], [[2, 2, 4], [2, 2, 4], [3, 4, 12], [5, 1, 5]], [4, 8]);
		$this->assertSame([3, 2], $aMap['impacts']);
		$this->assertSame(2, $aMap['cells'][2][2]['count']);
		$this->assertSame(1, $aMap['cells'][3][4]['count']);
		$this->assertSame('low', $aMap['cells'][2][2]['level'], '2 × 2 ≤ 4');
		$this->assertSame('medium', $aMap['cells'][3][2]['level']);
		$this->assertSame('high', $aMap['cells'][3][4]['level']);
		$this->assertSame(['low' => 2, 'medium' => 1, 'high' => 1], $aMap['totals'], 'a risk outside the grid still counts in the totals');
	}
}
