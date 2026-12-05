package com.sparrowwallet.drongo.crypto;

import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.address.Address;
import com.sparrowwallet.drongo.address.InvalidAddressException;
import com.sparrowwallet.drongo.policy.PolicyType;
import com.sparrowwallet.drongo.protocol.*;
import com.sparrowwallet.drongo.psbt.PSBT;
import com.sparrowwallet.drongo.psbt.PSBTInput;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.security.SignatureException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

public class Bip322Test {
    @Test
    public void getBip322TaggedHash() {
        byte[] empty = Bip322.getBip322MessageHash("");
        Assertions.assertArrayEquals(Utils.hexToBytes("c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1"), empty);

        byte[] hello = Bip322.getBip322MessageHash("Hello World");
        Assertions.assertArrayEquals(Utils.hexToBytes("f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a"), hello);
    }

    @Test
    public void signMessageBip322() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);
        Assertions.assertEquals("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l", address.toString());

        String signature = Bip322.signMessageBip322(ScriptType.P2WPKH, "", privKey);
        Assertions.assertEquals("smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=", signature);

        String signature2 = Bip322.signMessageBip322(ScriptType.P2WPKH, "Hello World", privKey);
        Assertions.assertEquals("smpAkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=", signature2);
    }

    @Test
    public void verifyMessageBip322Fail() throws InvalidAddressException, SignatureException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String message1 = "";
        String signature2 = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        Assertions.assertFalse(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message1, signature2));
    }

    @Test
    public void verifyMessageBip322() throws InvalidAddressException, SignatureException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String message1 = "";
        String signature1 = "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message1, signature1));

        String message2 = "Hello World";
        String signature2 = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message2, signature2));

        String signature3 = "smpAkgwRQIhAOzyynlqt93lOKJr+wmmxIens//zPzl9tqIOua93wO6MAiBi5n5EyAcPScOjf1lAqIUIQtr3zKNeavYabHyR8eGhowEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy";
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message2, signature3));
    }

    @Test
    public void verifyMessageBip322RejectsFullVariant() throws InvalidAddressException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String fullSignature = "fulAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
        Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, "", fullSignature));

        String pofSignature = "pofAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
        Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, "", pofSignature));
    }

    @Test
    public void signMessageBip322Taproot() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2TR.getAddress(PolicyType.SINGLE_HD, privKey);
        Assertions.assertEquals("bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3", address.toString());

        String signature = Bip322.signMessageBip322(ScriptType.P2TR, "Hello World", privKey);
        Assertions.assertEquals("smpAUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ==", signature);
    }

    @Test
    public void verifyMessageBip322Taproot() throws SignatureException {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2TR.getAddress(PolicyType.SINGLE_HD, privKey);
        Assertions.assertEquals("bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3", address.toString());

        String message1 = "Hello World";
        String signaturePrefixed = "smpAUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ==";
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address, message1, signaturePrefixed));

        String signatureLegacy = "AUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ==";
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address, message1, signatureLegacy));
    }

    @Test
    public void verifyMessageBip322TaprootSighashDefault() throws InvalidAddressException, SignatureException {
        //Taproot signatures may use SIGHASH_DEFAULT, which serializes as 64 bytes. These are the P2TR vectors from the BIP-322 test vector files.
        Address address = Address.fromString("bc1pcquvhrqv0q68t4m0hfq6tpn006qrskyc7yrqnp2uyrf2emg3wynsdjyk38");
        String signature = "smpAUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8";
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address, "PURVOQ544B6HUATVBJZN5EZJUU", signature));
        Assertions.assertFalse(Bip322.verifyMessageBip322(ScriptType.P2TR, address, "PURVOQ544B6HUATVBJZN5EZJUV", signature));

        Address address2 = Address.fromString("bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler");
        String signature2 = "AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R";
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address2, "No prefix fallback", signature2));
    }

    @Test
    public void verifyMessageBip322RejectsOtherSighashTypes() throws SignatureException {
        //BIP-322 only allows SIGHASH_ALL, or SIGHASH_DEFAULT where the output type supports it
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        ECKey pubKey = ECKey.fromPublicOnly(privKey);
        for(ScriptType scriptType : new ScriptType[] {ScriptType.P2WPKH, ScriptType.P2TR}) {
            Address address = scriptType.getAddress(PolicyType.SINGLE_HD, privKey);
            PSBT psbt = Bip322.getBip322Psbt(scriptType, address, "Hello World");
            PSBTInput psbtInput = psbt.getPsbtInputs().getFirst();
            psbtInput.setSigHash(SigHash.NONE);
            psbtInput.sign(scriptType.getOutputKey(PolicyType.SINGLE_HD, privKey));

            String signature = Bip322.getBip322SignatureFromPsbt(scriptType, psbt, pubKey);
            Assertions.assertFalse(Bip322.verifyMessageBip322(scriptType, address, "Hello World", signature));
        }
    }

    @Test
    public void verifyMessageBip322RejectsExplicitSighashDefault() throws InvalidAddressException, SignatureException {
        //BIP-341 only allows SIGHASH_DEFAULT as a 64 byte signature, so a 65 byte signature with a 0x00 sighash byte is invalid
        Address address = Address.fromString("bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler");
        byte[] witness = Base64.getDecoder().decode("AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R");
        byte[] witnessExplicit = Arrays.copyOf(witness, witness.length + 1);
        witnessExplicit[1] = 65;
        Assertions.assertFalse(Bip322.verifyMessageBip322(ScriptType.P2TR, address, "No prefix fallback", Base64.getEncoder().encodeToString(witnessExplicit)));
    }

    @Test
    public void signMessageBip322NestedSegwit() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2SH_P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);
        Assertions.assertEquals("37qyp7jQAzqb2rCBpMvVtLDuuzKAUCVnJb", address.toString());

        Assertions.assertThrows(UnsupportedOperationException.class, () -> Bip322.signMessageBip322(ScriptType.P2SH_P2WPKH, "Hello World", privKey));
    }

    @Test
    public void verifyMessageBip322NestedSegwit() throws SignatureException {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2SH_P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);
        Assertions.assertEquals("37qyp7jQAzqb2rCBpMvVtLDuuzKAUCVnJb", address.toString());

        String message1 = "Hello World";
        String signature1 = "AkcwRAIgHx821fcP3D4R6RsXHF8kXza4d/SqpKGaGu++AEQjJz0CIH9cN5XGDkgkqqF9OMTbYvhgI7Yp9NoHXEgLstjqDOqDASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        Assertions.assertThrows(UnsupportedOperationException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2SH_P2WPKH, address, message1, signature1));
    }

    @Test
    public void getBip322Psbt() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);

        PSBT psbt = Bip322.getBip322Psbt(ScriptType.P2WPKH, address, "Hello World");
        Assertions.assertEquals(1, psbt.getPsbtInputs().size());
        PSBTInput psbtInput = psbt.getPsbtInputs().get(0);
        Assertions.assertNotNull(psbtInput.getWitnessUtxo());
        Assertions.assertEquals(SigHash.ALL, psbtInput.getSigHash());
        Assertions.assertEquals(0, psbt.getTransaction().getVersion());
        Assertions.assertEquals("Hello World", psbt.getGenericSignedMessage());
    }

    @Test
    public void getBip322PsbtMessageRoundTrip() throws com.sparrowwallet.drongo.psbt.PSBTParseException {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);

        String message = "UTF-8 support: öäüéàè 测试文本 😄";
        PSBT psbt = Bip322.getBip322Psbt(ScriptType.P2WPKH, address, message);
        Assertions.assertEquals(message, psbt.getGenericSignedMessage());

        PSBT roundTrip = new PSBT(psbt.serialize(), false);
        Assertions.assertEquals(message, roundTrip.getGenericSignedMessage());
    }

    @Test
    public void getBip322PsbtTaproot() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        Address address = ScriptType.P2TR.getAddress(PolicyType.SINGLE_HD, privKey);

        PSBT psbt = Bip322.getBip322Psbt(ScriptType.P2TR, address, "Hello World");
        Assertions.assertEquals(1, psbt.getPsbtInputs().size());
        PSBTInput psbtInput = psbt.getPsbtInputs().get(0);
        Assertions.assertNotNull(psbtInput.getWitnessUtxo());
        Assertions.assertEquals(SigHash.ALL, psbtInput.getSigHash());
    }

    @Test
    public void getBip322SignatureFromPsbt() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        ECKey pubKey = ECKey.fromPublicOnly(privKey);
        Address address = ScriptType.P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);

        PSBT psbt = Bip322.getBip322Psbt(ScriptType.P2WPKH, address, "Hello World");
        psbt.getPsbtInputs().get(0).sign(ScriptType.P2WPKH.getOutputKey(PolicyType.SINGLE_HD, privKey));

        String sigFromPsbt = Bip322.getBip322SignatureFromPsbt(ScriptType.P2WPKH, psbt, pubKey);
        String sigDirect = Bip322.signMessageBip322(ScriptType.P2WPKH, "Hello World", privKey);
        Assertions.assertEquals(sigDirect, sigFromPsbt);
    }

    @Test
    public void getBip322SignatureFromPsbtTaproot() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        ECKey pubKey = ECKey.fromPublicOnly(privKey);
        Address address = ScriptType.P2TR.getAddress(PolicyType.SINGLE_HD, privKey);

        PSBT psbt = Bip322.getBip322Psbt(ScriptType.P2TR, address, "Hello World");
        psbt.getPsbtInputs().get(0).sign(ScriptType.P2TR.getOutputKey(PolicyType.SINGLE_HD, privKey));

        String sigFromPsbt = Bip322.getBip322SignatureFromPsbt(ScriptType.P2TR, psbt, pubKey);
        String sigDirect = Bip322.signMessageBip322(ScriptType.P2TR, "Hello World", privKey);
        Assertions.assertEquals(sigDirect, sigFromPsbt);
    }

    @Test
    public void getBip322SignatureFromUnsignedPsbt() {
        ECKey privKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        ECKey pubKey = ECKey.fromPublicOnly(privKey);
        Address address = ScriptType.P2WPKH.getAddress(PolicyType.SINGLE_HD, privKey);

        PSBT psbt = Bip322.getBip322Psbt(ScriptType.P2WPKH, address, "Hello World");
        Assertions.assertThrows(IllegalArgumentException.class, () -> Bip322.getBip322SignatureFromPsbt(ScriptType.P2WPKH, psbt, pubKey));
    }

    @Test
    public void signMessageBip322Sp() throws SignatureException {
        ECKey spendPrivKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        byte[] tweak = Utils.hexToBytes("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        ECKey spendPubKey = ECKey.fromPublicOnly(spendPrivKey);
        ECKey tweakPoint = ECKey.fromPublicOnly(ECKey.fromPrivate(tweak));
        ECKey outputKey = spendPubKey.add(tweakPoint, true);
        Address address = ScriptType.P2TR.getAddress(PolicyType.SINGLE_SP, outputKey);

        String signature = Bip322.signMessageBip322Sp(address, "Hello World", spendPrivKey, tweak);
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address, "Hello World", signature));

        //An SP signature for the same key but a different tweak must not verify against the first address
        byte[] tweak2 = Utils.hexToBytes("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
        ECKey tweakPoint2 = ECKey.fromPublicOnly(ECKey.fromPrivate(tweak2));
        ECKey outputKey2 = spendPubKey.add(tweakPoint2, true);
        Address address2 = ScriptType.P2TR.getAddress(PolicyType.SINGLE_SP, outputKey2);
        String signature2 = Bip322.signMessageBip322Sp(address2, "Hello World", spendPrivKey, tweak2);
        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address2, "Hello World", signature2));
        Assertions.assertFalse(Bip322.verifyMessageBip322(ScriptType.P2TR, address, "Hello World", signature2));
    }

    @Test
    public void getBip322PsbtSp() {
        ECKey spendPrivKey = DumpedPrivateKey.fromBase58("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").getKey();
        byte[] tweak = Utils.hexToBytes("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        ECKey spendPubKey = ECKey.fromPublicOnly(spendPrivKey);
        ECKey tweakPoint = ECKey.fromPublicOnly(ECKey.fromPrivate(tweak));
        ECKey outputKey = spendPubKey.add(tweakPoint, true);
        Address address = ScriptType.P2TR.getAddress(PolicyType.SINGLE_SP, outputKey);

        PSBT psbt = Bip322.getBip322PsbtSp(address, "Hello World", tweak, java.util.Collections.emptyMap());
        Assertions.assertEquals(1, psbt.getPsbtInputs().size());
        PSBTInput psbtInput = psbt.getPsbtInputs().get(0);
        Assertions.assertNotNull(psbtInput.getWitnessUtxo());
        Assertions.assertArrayEquals(tweak, psbtInput.getSilentPaymentsTweak());
        Assertions.assertNull(psbtInput.getTapInternalKey());
        Assertions.assertTrue(psbtInput.getTapDerivedPublicKeys().isEmpty());
    }

    @Test
    public void verifyMessageBip322Multisig() throws SignatureException, InvalidAddressException {
        Address address = Address.fromString("bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3");

        String message1 = "This will be a p2wsh 3-of-3 multisig BIP 322 signed message";
        String signature1 = "smpBQBIMEUCIQDQoXvGKLH58exuujBOta+7+GN7vi0lKwiQxzBpuNuXuAIgIE0XYQlFDOfxbegGYYzlf+tqegleAKE6SXYIa1U+uCcBRzBEAiATegywVl6GWrG9jJuPpNwtgHKyVYCX2yfuSSDRFATAaQIgTLlU6reLQsSIrQSF21z3PtUO2yAUseUWGZqRUIE7VKoBSDBFAiEAgxtpidsU0Z4u/+5RB9cyeQtoCW5NcreLJmWXZ8kXCZMCIBR1sXoEinhZE4CF9P9STGIcMvCuZjY6F5F0XTVLj9SjAWlTIQP3dyWvTZjUENWJowMWBsQrrXCUs20Gu5YF79CG5Ga0XSEDwqI5GVBOuFkFzQOGH5eTExSAj2Z/LDV/hbcvAPQdlJMhA17FuuJd+4wGuj+ZbVxEsFapTKAOwyhfw9qpch52JKxbU64=";

        Assertions.assertThrows(IllegalArgumentException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2TR, address, message1, signature1));
    }

    @Test
    public void verifyMessageBip322P2WPKHRejectsExtraWitnessElements() throws InvalidAddressException, SignatureException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String message = "Hello World";
        String signature = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, signature));

        byte[] signatureEncoded = Base64.getDecoder().decode(signature);
        TransactionWitness witness = new TransactionWitness(null, signatureEncoded, 0);

        Assertions.assertEquals(2, witness.getPushCount());

        List<byte[]> pushes = new ArrayList<>(witness.getPushes());
        pushes.add(new byte[0]);

        TransactionWitness invalidWitness = new TransactionWitness(null, pushes);
        String invalidSignature = Base64.getEncoder().encodeToString(invalidWitness.toByteArray());

        Assertions.assertEquals(3, invalidWitness.getPushCount());

        Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, invalidSignature));
    }

    @Test
    public void verifyMessageBip322TaprootRejectsExtraWitnessElements() throws InvalidAddressException, SignatureException {
        Address address = Address.fromString("bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3");
        String message = "Hello World";
        String signature = "AUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ==";

        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2TR, address, message, signature));

        byte[] signatureEncoded = Base64.getDecoder().decode(signature);
        TransactionWitness witness = new TransactionWitness(null, signatureEncoded, 0);

        Assertions.assertEquals(1, witness.getPushCount());

        List<byte[]> pushes = new ArrayList<>(witness.getPushes());
        pushes.add(new byte[0]);

        TransactionWitness invalidWitness = new TransactionWitness(null, pushes);
        String invalidSignature = Base64.getEncoder().encodeToString(invalidWitness.toByteArray());

        Assertions.assertEquals(2, invalidWitness.getPushCount());

        Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2TR, address, message, invalidSignature));
    }

    @Test
    public void verifyMessageBip322RejectsTrailingBytes() throws InvalidAddressException, SignatureException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String message = "Hello World";
        String signature = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, signature));

        byte[] signatureEncoded = Base64.getDecoder().decode(signature);
        byte[] invalidSignatureEncoded = Arrays.copyOf(signatureEncoded, signatureEncoded.length + 1);

        String invalidSignature = Base64.getEncoder().encodeToString(invalidSignatureEncoded);

        Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, invalidSignature));
    }

    @Test
    public void verifyMessageBip322TaprootRejectsECDSASignature() throws InvalidAddressException {
        Address address = Address.fromString("bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3");
        String message = "Hello World";
        String signature = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        TransactionWitness witness = new TransactionWitness(null, Base64.getDecoder().decode(signature), 0);

        TransactionWitness invalidWitness = new TransactionWitness(null, List.of(witness.getPushes().getFirst()));
        String invalidSignature = Base64.getEncoder().encodeToString(invalidWitness.toByteArray());

        SignatureException exception = Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2TR, address, message, invalidSignature));

        Assertions.assertInstanceOf(IllegalArgumentException.class, exception.getCause());
    }

    @Test
    public void verifyMessageBip322P2WPKHRejectsSchnorrSignature() throws InvalidAddressException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String message = "Hello World";
        String signature = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
        String taprootSignature = "AUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ==";

        TransactionWitness witness = new TransactionWitness(null, Base64.getDecoder().decode(signature), 0);
        TransactionWitness taprootWitness = new TransactionWitness(null, Base64.getDecoder().decode(taprootSignature), 0);

        TransactionWitness invalidWitness = new TransactionWitness(null, List.of(taprootWitness.getPushes().getFirst(), witness.getPushes().getLast()));
        String invalidSignature = Base64.getEncoder().encodeToString(invalidWitness.toByteArray());

        SignatureException exception = Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, invalidSignature));

        Assertions.assertInstanceOf(VerificationException.NoncanonicalSignature.class, exception.getCause());
    }

    @Test
    public void verifyMessageBip322RejectsIncorrectSignaturePosition() throws InvalidAddressException, SignatureException {
        Address address = Address.fromString("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        String message = "Hello World";
        String signature = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

        Assertions.assertTrue(Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, signature));

        TransactionWitness witness = new TransactionWitness(null, Base64.getDecoder().decode(signature), 0);

        TransactionWitness invalidWitness = new TransactionWitness(null, List.of(witness.getPushes().getLast(), witness.getPushes().getFirst()));
        String invalidSignature = Base64.getEncoder().encodeToString(invalidWitness.toByteArray());

        SignatureException exception = Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, invalidSignature));

        Assertions.assertInstanceOf(VerificationException.NoncanonicalSignature.class, exception.getCause());
    }

    @Test
    public void verifyMessageBip322RejectsNonCanonicalDER() throws InvalidAddressException {
        Address address = Address.fromString("bc1qrpg5pw65wp9fuu6szma202xmaezyn0wumxh02v");
        String message = "probe";

        //BIP322 negative test vector with excessive R padding: https://github.com/guggero/bips/blob/5342ee112b55b86ed3771ec23a2d749e92e25a3d/bip-0322/generated-negative-test-vectors.json
        String invalidSignature = "smpAkkwRgIiAADa2vBQCxkrsHln9vbsxdLA+At7l02tJV2C47lNGOziugIgbVmwliFaenRsVWXJbQGFhcb7MiTFVL/gsu9GeQL/tzwBIQOgQ02eR/PIYjVHfHsa5q5dNELUmxlDwrdSpo4qR+JHxw==";

        SignatureException exception = Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, invalidSignature));

        Assertions.assertInstanceOf(VerificationException.NoncanonicalSignature.class, exception.getCause());
    }

    @Test
    public void verifyMessageBip322RejectsHighS() throws InvalidAddressException {
        Address address = Address.fromString("bc1qm5gqhe7e46jhyy2ca00x66slmrlljwa33n9fts");
        String message = "probe";

        //BIP322 negative test vector with high S value: https://github.com/guggero/bips/blob/5342ee112b55b86ed3771ec23a2d749e92e25a3d/bip-0322/generated-negative-test-vectors.json
        String invalidSignature = "smpAkgwRQIgSqwHtZMaEOV0TdN0WtuQ5CYyJWWq4QSpOvav5T44fxMCIQC1rEYpR+lu0X6XDkBc8jR1clIsREd+woGHt3eQ+cnodgEhA9ARFdVI51YbFcOPAE1zRjNofPRBliAJW8Ww9HBwr+ha";

        SignatureException exception = Assertions.assertThrows(SignatureException.class, () -> Bip322.verifyMessageBip322(ScriptType.P2WPKH, address, message, invalidSignature));

        Assertions.assertInstanceOf(VerificationException.class, exception.getCause());
        Assertions.assertEquals("S-value is not canonical.", exception.getCause().getMessage());
    }
}
