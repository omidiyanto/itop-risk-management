<?php

namespace ItopRiskManagement\Tests\Unit;

use ItopRiskManagement\Service\Monarc;
use PHPUnit\Framework\TestCase;

/** Password protected MONARC exports must be readable both ways. */
class MonarcCryptoTest extends TestCase
{
	private const JSON = '{"type":"anr","monarc_version":"2.14.3","label":"Ünïcödé"}';

	public function testReadsWhatMonarcWrites(): void
	{
		// Exactly the call of MONARC (EncryptDecryptHelperTrait::encrypt)
		$sMonarcFile = @openssl_encrypt(self::JSON, 'AES-256-CBC', hash('sha512', 's3cret'));
		$this->assertSame(self::JSON, Monarc::Decrypt($sMonarcFile, 's3cret'));
	}

	public function testReadsLegacyMonarcFiles(): void
	{
		$sLegacy = openssl_encrypt(self::JSON, 'AES-256-ECB', hash('md5', 's3cret'));
		$this->assertSame(self::JSON, Monarc::Decrypt($sLegacy, 's3cret'));
	}

	public function testMonarcReadsWhatWeWrite(): void
	{
		$sOurFile = Monarc::Encrypt(self::JSON, 's3cret');
		$this->assertSame(self::JSON, @openssl_decrypt($sOurFile, 'AES-256-CBC', hash('sha512', 's3cret')));
	}

	public function testWrongPassword(): void
	{
		$this->assertNotSame(self::JSON, Monarc::Decrypt(Monarc::Encrypt(self::JSON, 's3cret'), 'wrong'));
	}

	public function testCodeMapping(): void
	{
		$this->assertSame(4, Monarc::ToMonarc(Monarc::KIND_OF_MEASURE, 'shared'));
		$this->assertSame(5, Monarc::ToMonarc(Monarc::KIND_OF_MEASURE, 'not_treated'), 'the current MONARC code');
		$this->assertSame(99, Monarc::ToMonarc(Monarc::KIND_OF_MEASURE, 'unknown', 99));
	}
}
