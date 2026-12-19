<?php
/**
 * @copyright Copyright (C) 2026
 * @license   http://opensource.org/licenses/AGPL-3.0
 */

namespace ItopRiskManagement\Service;

/**
 * Minimal Word (OOXML) document: headings, paragraphs, tables, page breaks. No dependency: a docx is a zip of XML.
 * All text is escaped, and characters XML does not allow are removed.
 */
final class DocxWriter
{
	private const W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
	/** @var string[] */
	private array $aBody = [];

	public function __construct(private string $sTitle = '')
	{
	}

	public function Heading(string $sText, int $iLevel = 1): self
	{
		$this->aBody[] = '<w:p><w:pPr><w:pStyle w:val="Heading'.max(1, min(3, $iLevel)).'"/></w:pPr>'.self::Run($sText).'</w:p>';

		return $this;
	}

	public function Paragraph(string $sText, bool $bBold = false): self
	{
		$this->aBody[] = '<w:p>'.self::Run($sText, $bBold).'</w:p>';

		return $this;
	}

	/** Label: value lines */
	public function Fields(array $aFields): self
	{
		foreach ($aFields as $sLabel => $sValue) {
			$this->aBody[] = '<w:p>'.self::Run($sLabel.': ', true).self::Run((string)$sValue).'</w:p>';
		}

		return $this;
	}

	/**
	 * @param string[] $aHeader
	 * @param array<array<string|array{text: string, fill?: string}>> $aRows a cell is a text, or a text with a background colour (RRGGBB)
	 */
	public function Table(array $aHeader, array $aRows): self
	{
		if ($aRows === []) {
			return $this->Paragraph('-');
		}
		$sXml = '<w:tbl><w:tblPr><w:tblStyle w:val="Grid"/><w:tblW w:w="5000" w:type="pct"/></w:tblPr>';
		$sXml .= '<w:tr><w:trPr><w:tblHeader/></w:trPr>';
		foreach ($aHeader as $sText) {
			$sXml .= self::Cell(['text' => (string)$sText, 'fill' => 'D9E2F3'], true);
		}
		$sXml .= '</w:tr>';
		foreach ($aRows as $aRow) {
			$sXml .= '<w:tr>';
			foreach ($aRow as $cell) {
				$sXml .= self::Cell(is_array($cell) ? $cell : ['text' => (string)$cell], false);
			}
			$sXml .= '</w:tr>';
		}
		$this->aBody[] = $sXml.'</w:tbl><w:p/>';

		return $this;
	}

	public function PageBreak(): self
	{
		$this->aBody[] = '<w:p><w:r><w:br w:type="page"/></w:r></w:p>';

		return $this;
	}

	/** @return string the content of the .docx file */
	public function Render(): string
	{
		$sFile = tempnam(sys_get_temp_dir(), 'riskdocx');
		$oZip = new \ZipArchive();
		if ($sFile === false || $oZip->open($sFile, \ZipArchive::OVERWRITE) !== true) {
			throw new \RuntimeException('Cannot create the document');
		}
		$sXmlHead = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
		$oZip->addFromString('[Content_Types].xml', $sXmlHead.'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
			.'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
			.'<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
			.'<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
			.'<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>');
		$oZip->addFromString('_rels/.rels', $sXmlHead.'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
			.'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
			.'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>');
		$oZip->addFromString('word/_rels/document.xml.rels', $sXmlHead.'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
			.'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>');
		$oZip->addFromString('docProps/core.xml', $sXmlHead.'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
			.' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
			.'<dc:title>'.self::Escape($this->sTitle).'</dc:title><dcterms:created xsi:type="dcterms:W3CDTF">'.gmdate('Y-m-d\TH:i:s\Z').'</dcterms:created></cp:coreProperties>');
		$oZip->addFromString('word/styles.xml', $sXmlHead.'<w:styles xmlns:w="'.self::W.'">'
			.'<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="20"/></w:rPr></w:rPrDefault>'
			.'<w:pPrDefault><w:pPr><w:spacing w:after="80"/></w:pPr></w:pPrDefault></w:docDefaults>'
			.'<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
			.self::HeadingStyle(1, 32, '1F3864').self::HeadingStyle(2, 26, '2F5496').self::HeadingStyle(3, 22, '2F5496')
			.'<w:style w:type="table" w:styleId="Grid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders>'
			.'<w:top w:val="single" w:sz="4" w:color="A6A6A6"/><w:left w:val="single" w:sz="4" w:color="A6A6A6"/><w:bottom w:val="single" w:sz="4" w:color="A6A6A6"/>'
			.'<w:right w:val="single" w:sz="4" w:color="A6A6A6"/><w:insideH w:val="single" w:sz="4" w:color="A6A6A6"/><w:insideV w:val="single" w:sz="4" w:color="A6A6A6"/>'
			.'</w:tblBorders><w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>');
		$oZip->addFromString('word/document.xml', $sXmlHead.'<w:document xmlns:w="'.self::W.'"><w:body>'.implode('', $this->aBody)
			.'<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr>'
			.'</w:body></w:document>');
		$oZip->close();
		$sContent = (string)file_get_contents($sFile);
		unlink($sFile);

		return $sContent;
	}

	private static function HeadingStyle(int $iLevel, int $iSize, string $sColour): string
	{
		return '<w:style w:type="paragraph" w:styleId="Heading'.$iLevel.'"><w:name w:val="heading '.$iLevel.'"/><w:basedOn w:val="Normal"/>'
			.'<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="'.($iLevel - 1).'"/></w:pPr>'
			.'<w:rPr><w:b/><w:color w:val="'.$sColour.'"/><w:sz w:val="'.$iSize.'"/></w:rPr></w:style>';
	}

	private static function Cell(array $aCell, bool $bBold): string
	{
		$sFill = isset($aCell['fill']) && preg_match('/^[0-9A-Fa-f]{6}$/', $aCell['fill']) ? '<w:shd w:val="clear" w:color="auto" w:fill="'.$aCell['fill'].'"/>' : '';

		return '<w:tc><w:tcPr>'.$sFill.'</w:tcPr><w:p>'.self::Run($aCell['text'], $bBold).'</w:p></w:tc>';
	}

	/** A run of text; line breaks are kept. */
	private static function Run(string $sText, bool $bBold = false): string
	{
		$aLines = preg_split('/\r\n|\r|\n/', $sText);

		return '<w:r>'.($bBold ? '<w:rPr><w:b/></w:rPr>' : '')
			.implode('<w:br/>', array_map(fn($sLine) => '<w:t xml:space="preserve">'.self::Escape($sLine).'</w:t>', $aLines)).'</w:r>';
	}

	public static function Escape(string $sText): string
	{
		$sText = (string)preg_replace('/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', mb_convert_encoding($sText, 'UTF-8', 'UTF-8'));

		return htmlspecialchars($sText, ENT_XML1 | ENT_QUOTES, 'UTF-8');
	}
}
