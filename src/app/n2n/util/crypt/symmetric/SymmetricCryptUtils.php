<?php
namespace n2n\util\crypt\symmetric;


use n2n\util\crypt\OpenSslUtils;
use n2n\util\crypt\PlainSecret;
use n2n\util\crypt\symmetric\SymmetricAlgorithm;
use n2n\util\crypt\symmetric\EncryptedSecret;
use n2n\util\crypt\ex\DecryptionFailedException;

class SymmetricCryptUtils {
	const NONCE_LENGTH = 12;
	const TAG_LENGTH = 16;

	static function encrypt(PlainSecret $plainSecret, string $key, ?string $aad = null,
			SymmetricAlgorithm $algorithm = SymmetricAlgorithm::AES_256_GCM): EncryptedSecret {
		$nonce = OpenSslUtils::randomPseudoBytes(self::NONCE_LENGTH);
		$tag = '';
		$ciphertext = OpenSslUtils::encrypt($plainSecret->reveal(), $algorithm->value, $key, OPENSSL_RAW_DATA, $nonce,
				$tag, $aad ?? '', self::TAG_LENGTH);
		return new EncryptedSecret(base64_encode($nonce), base64_encode($tag), base64_encode($ciphertext));
	}

	/**
	 * @throws DecryptionFailedException if the secret was tampered with, a field is not valid base64, the tag is
	 * 		not exactly {@see self::TAG_LENGTH} bytes long or the key, aad or algorithm don't match.
	 */
	static function decrypt(EncryptedSecret $encryptedSecret, string $key, ?string $aad = null,
			SymmetricAlgorithm $algorithm = SymmetricAlgorithm::AES_256_GCM): PlainSecret {
		$tag = self::base64Decode($encryptedSecret->tag);
		// openssl_decrypt() also accepts truncated GCM tags (down to 1 byte), which would make forging
		// a secret a matter of a few hundred attempts.
		if (strlen($tag) !== self::TAG_LENGTH) {
			throw new DecryptionFailedException('Invalid tag length.');
		}

		return PlainSecret::from(OpenSslUtils::decrypt(self::base64Decode($encryptedSecret->ciphertext),
				$algorithm->value, $key, OPENSSL_RAW_DATA, self::base64Decode($encryptedSecret->nonce),
				$tag, $aad ?? ''));
	}

	private static function base64Decode(string $value): string {
		$decoded = base64_decode($value, true);
		if ($decoded === false) {
			throw new DecryptionFailedException('Invalid encrypted secret: field is not valid base64.');
		}
		return $decoded;
	}
}
