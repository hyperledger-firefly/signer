// Copyright © 2024 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ethsigner

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/hyperledger-firefly/common/pkg/ffapi"
	"github.com/hyperledger-firefly/signer/mocks/secp256k1mocks"
	"github.com/hyperledger-firefly/signer/pkg/ethtypes"
	"github.com/hyperledger-firefly/signer/pkg/rlp"
	"github.com/hyperledger-firefly/signer/pkg/secp256k1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/sha3"
)

func TestEncodeExistingLegacyEIP155(t *testing.T) {

	inputData, err := hex.DecodeString(
		"3674e15c00000000000000000000000000000000000000000000000000000000000000a03f04a4e93ded4d2aaa1a41d617e55c59ac5f1b28a47047e2a526e76d45eb9681d19642e9120d63a9b7f5f537565a430d8ad321ef1bc76689a4b3edc861c640fc00000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000966665f73797374656d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002e516d58747653456758626265506855684165364167426f3465796a7053434b437834515a4c50793548646a6177730000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a1f7502c8f8797999c0c6b9c2da653ea736598ed0daa856c47ae71411aa8fea2")
	assert.NoError(t, err)

	// The expected raw legacy transaction as queried from a node
	expectedRaw, err := hex.DecodeString(
		"f901e70380829e7e94497eedc4299dea2f2a364be10025d0ad0f702de380b901843674e15c00000000000000000000000000000000000000000000000000000000000000a03f04a4e93ded4d2aaa1a41d617e55c59ac5f1b28a47047e2a526e76d45eb9681d19642e9120d63a9b7f5f537565a430d8ad321ef1bc76689a4b3edc861c640fc00000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000966665f73797374656d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002e516d58747653456758626265506855684165364167426f3465796a7053434b437834515a4c50793548646a6177730000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a1f7502c8f8797999c0c6b9c2da653ea736598ed0daa856c47ae71411aa8fea2820feea002e6e9728373680d0a7d75f99697d3887069dd5db4b9581c42bfb5749fb5fc80a0032e8717112b372f41c4a2a46ad0ea807f56645990130cbbc60614f2240a3a1a")
	assert.NoError(t, err)

	txn := Transaction{
		Nonce:    ethtypes.NewHexInteger64(3),
		GasLimit: ethtypes.NewHexInteger64(40574),
		To:       ethtypes.MustNewAddress("0x497eedc4299dea2f2a364be10025d0ad0f702de3"),
		Data:     inputData,
	}
	sig := &secp256k1.SignatureData{
		V: big.NewInt(0xfee),
		R: new(big.Int),
		S: new(big.Int),
	}
	sig.R.SetString("0x2e6e9728373680d0a7d75f99697d3887069dd5db4b9581c42bfb5749fb5fc80", 0)
	sig.S.SetString("0x32e8717112b372f41c4a2a46ad0ea807f56645990130cbbc60614f2240a3a1a", 0)
	rlpList := txn.BuildLegacy()
	rlpList = txn.addSignature(rlpList, sig)
	raw := rlpList.Encode()

	assert.Equal(t, expectedRaw, raw)

}

func TestEncodeExistingEIP1559(t *testing.T) {

	// Sample from TX 0x61ca9c99c1d752fb3bda568b8566edf33ba93585c64a970566e6dfb540a5cbc1

	inputData, err := hex.DecodeString(
		"a0712d680000000000000000000000000000000000000000000000000000000000000001")
	assert.NoError(t, err)

	// The expected raw EIP1559 transaction as queried from a node
	expectedRaw, err := hex.DecodeString(
		"02f89701248459682f00854e58be5c3c8302b13d943c99f2a4b366d46bcf2277639a135a6d1288eceb878e1bc9bf040000a4a0712d680000000000000000000000000000000000000000000000000000000000000001c001a0ea6e1513d716146af3a02e1497fbe7fc3b2ffb08ccb4a1bfef4eaa2a122f62dfa00ddc23aec20948a55d3e1f8afd29b5570d8d279450a472b55561ef6afe4a07ff")
	assert.NoError(t, err)

	txn := Transaction{
		Nonce:                ethtypes.NewHexInteger64(0x24),
		MaxFeePerGas:         ethtypes.NewHexInteger64(0x4e58be5c3c),
		MaxPriorityFeePerGas: ethtypes.NewHexInteger64(0x59682f00),
		GasLimit:             ethtypes.NewHexInteger64(0x2b13d),
		Value:                ethtypes.NewHexInteger64(0x8e1bc9bf040000),
		To:                   ethtypes.MustNewAddress("0x3c99f2a4b366d46bcf2277639a135a6d1288eceb"),
		Data:                 inputData,
	}
	sig := &secp256k1.SignatureData{
		V: big.NewInt(1),
		R: new(big.Int),
		S: new(big.Int),
	}
	sig.R.SetString("0xea6e1513d716146af3a02e1497fbe7fc3b2ffb08ccb4a1bfef4eaa2a122f62df", 0)
	sig.S.SetString("0xddc23aec20948a55d3e1f8afd29b5570d8d279450a472b55561ef6afe4a07ff", 0)
	rlpList := txn.Build1559(1)
	rlpList = txn.addSignature(rlpList, sig)
	raw := append([]byte{TransactionType1559}, rlpList.Encode()...)

	assert.Equal(t, ethtypes.HexBytesPlain(expectedRaw).String(), ethtypes.HexBytesPlain(raw).String())

}

func TestSignLegacyEIP155(t *testing.T) {

	inputData, err := hex.DecodeString(
		"3674e15c00000000000000000000000000000000000000000000000000000000000000a03f04a4e93ded4d2aaa1a41d617e55c59ac5f1b28a47047e2a526e76d45eb9681d19642e9120d63a9b7f5f537565a430d8ad321ef1bc76689a4b3edc861c640fc00000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000966665f73797374656d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002e516d58747653456758626265506855684165364167426f3465796a7053434b437834515a4c50793548646a6177730000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a1f7502c8f8797999c0c6b9c2da653ea736598ed0daa856c47ae71411aa8fea2")
	assert.NoError(t, err)

	txn := Transaction{
		Nonce:    ethtypes.NewHexInteger64(3),
		GasPrice: ethtypes.NewHexInteger64(100000000),
		GasLimit: ethtypes.NewHexInteger64(40574),
		To:       ethtypes.MustNewAddress("0x497eedc4299dea2f2a364be10025d0ad0f702de3"),
		Data:     inputData,
		Value:    ethtypes.NewHexInteger64(100000000),
	}
	keypair, err := secp256k1.GenerateSecp256k1KeyPair()
	assert.NoError(t, err)

	raw, err := txn.SignLegacyEIP155(keypair, 1001)
	assert.NoError(t, err)

	signer, txr, err := RecoverRawTransaction(context.Background(), raw, 1001)
	assert.NoError(t, err)
	assert.Equal(t, keypair.Address.String(), signer.String())
	jsonCompare(t, txn, *txr)

	_, _, err = RecoverRawTransaction(context.Background(), raw, 1002)
	assert.Regexp(t, "FF22085", err)

}

func TestSignAutoEIP1559(t *testing.T) {

	inputData, err := hex.DecodeString(
		"3674e15c00000000000000000000000000000000000000000000000000000000000000a03f04a4e93ded4d2aaa1a41d617e55c59ac5f1b28a47047e2a526e76d45eb9681d19642e9120d63a9b7f5f537565a430d8ad321ef1bc76689a4b3edc861c640fc00000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000966665f73797374656d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002e516d58747653456758626265506855684165364167426f3465796a7053434b437834515a4c50793548646a6177730000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a1f7502c8f8797999c0c6b9c2da653ea736598ed0daa856c47ae71411aa8fea2")
	assert.NoError(t, err)

	txn := Transaction{
		Nonce:                ethtypes.NewHexInteger64(3),
		MaxPriorityFeePerGas: ethtypes.NewHexInteger64(123456780),
		MaxFeePerGas:         ethtypes.NewHexInteger64(150000000),
		GasLimit:             ethtypes.NewHexInteger64(40574),
		To:                   ethtypes.MustNewAddress("0x497eedc4299dea2f2a364be10025d0ad0f702de3"),
		Data:                 inputData,
		Value:                ethtypes.NewHexInteger64(100000000),
	}
	keypair, err := secp256k1.GenerateSecp256k1KeyPair()
	assert.NoError(t, err)

	raw, err := txn.Sign(keypair, 1001)
	assert.NoError(t, err)

	signer, txr, err := RecoverRawTransaction(context.Background(), raw, 1001)
	assert.NoError(t, err)
	assert.Equal(t, keypair.Address.String(), signer.String())
	jsonCompare(t, txn, *txr)

}

func TestSignLegacyOriginal(t *testing.T) {

	inputData, err := hex.DecodeString(
		"3674e15c00000000000000000000000000000000000000000000000000000000000000a03f04a4e93ded4d2aaa1a41d617e55c59ac5f1b28a47047e2a526e76d45eb9681d19642e9120d63a9b7f5f537565a430d8ad321ef1bc76689a4b3edc861c640fc00000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000966665f73797374656d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002e516d58747653456758626265506855684165364167426f3465796a7053434b437834515a4c50793548646a6177730000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a1f7502c8f8797999c0c6b9c2da653ea736598ed0daa856c47ae71411aa8fea2")
	assert.NoError(t, err)

	txn := Transaction{
		Nonce:    ethtypes.NewHexInteger64(3),
		GasPrice: ethtypes.NewHexInteger64(100000000),
		GasLimit: ethtypes.NewHexInteger64(40574),
		To:       ethtypes.MustNewAddress("0x497eedc4299dea2f2a364be10025d0ad0f702de3"),
		Data:     inputData,
		Value:    ethtypes.NewHexInteger64(100000000),
	}
	keypair, err := secp256k1.GenerateSecp256k1KeyPair()
	assert.NoError(t, err)

	raw, err := txn.SignLegacyOriginal(keypair)
	assert.NoError(t, err)

	signer, txr, err := RecoverRawTransaction(context.Background(), raw, 1001)
	assert.NoError(t, err)
	assert.Equal(t, keypair.Address.String(), signer.String())
	jsonCompare(t, txn, *txr)

}

func TestSignFail(t *testing.T) {

	txn := Transaction{}

	_, err := txn.SignLegacyOriginal(nil)
	assert.Error(t, err)

	_, err = txn.SignLegacyEIP155(nil, 0)
	assert.Error(t, err)

	_, err = txn.SignEIP1559(nil, 0)
	assert.Error(t, err)

}

func TestSignNilSigner(t *testing.T) {
	txn := Transaction{}
	_, err := txn.Sign(nil, 1001)
	assert.Regexp(t, "FF22064", err)
}

func TestSignLegacyOriginalNilSigner(t *testing.T) {
	txn := Transaction{}
	_, err := txn.SignLegacyOriginal(nil)
	assert.Regexp(t, "FF22064", err)
}

func TestSignLegacyOriginaSignerError(t *testing.T) {
	txn := Transaction{}
	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err := txn.SignLegacyOriginal(msn)
	assert.Regexp(t, "pop", err)
}

func TestSignLegacyEIP155Error(t *testing.T) {
	txn := Transaction{}
	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err := txn.SignLegacyEIP155(msn, 12345)
	assert.Regexp(t, "pop", err)
}
func TestSignEIP1559Error(t *testing.T) {
	txn := Transaction{}
	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err := txn.SignEIP1559(msn, 12345)
	assert.Regexp(t, "pop", err)
}

func TestEthTXDocumented(t *testing.T) {
	ffapi.CheckObjectDocumented(&Transaction{})
}

func jsonCompare(t *testing.T, expected, actual interface{}) {
	expectedJSON, err := json.Marshal(expected)
	assert.NoError(t, err)
	actualJSON, err := json.Marshal(actual)
	assert.NoError(t, err)
	assert.JSONEq(t, (string)(expectedJSON), (string)(actualJSON))

}

func TestRecoverRawTransactionEmpty(t *testing.T) {
	_, _, err := RecoverRawTransaction(context.Background(), []byte{}, 1001)
	assert.Regexp(t, "FF22081", err)
}

func TestRecoverRawTransactionInvalidType(t *testing.T) {
	_, _, err := RecoverRawTransaction(context.Background(), []byte{0x03}, 1001)
	assert.Regexp(t, "FF22082.*0x03", err)
}

func TestRecoverLegacyTransactionEmpty(t *testing.T) {
	_, _, err := RecoverLegacyRawTransaction(context.Background(), []byte{}, 1001)
	assert.Regexp(t, "FF22083", err)
}

func TestRecoverLegacyBadData(t *testing.T) {
	_, _, err := RecoverLegacyRawTransaction(context.Background(), []byte{0xff}, 1001)
	assert.Regexp(t, "FF22083", err)
}

func TestRecoverLegacyBadStructure(t *testing.T) {
	_, _, err := RecoverLegacyRawTransaction(context.Background(), (rlp.List{
		rlp.WrapInt(big.NewInt(12345)),
	}).Encode(), 1001)
	assert.Regexp(t, "FF22083.*EOF", err)
}

func TestRecoverEIP1559TransactionEmpty(t *testing.T) {
	_, _, err := RecoverEIP1559Transaction(context.Background(), []byte{}, 1001)
	assert.Regexp(t, "FF22084.*TransactionType", err)
}

func TestRecoverEIP1559BadData(t *testing.T) {
	_, _, err := RecoverEIP1559Transaction(context.Background(), []byte{TransactionType1559, 0xff}, 1001)
	assert.Regexp(t, "FF22084", err)
}

func TestRecoverEIP1559BadStructure(t *testing.T) {
	_, _, err := RecoverEIP1559Transaction(context.Background(), append([]byte{TransactionType1559}, (rlp.List{
		rlp.WrapInt(big.NewInt(12345)),
	}).Encode()...), 1001)
	assert.Regexp(t, "FF22084.*EOF", err)
}

func TestDecodeEIP1559SignaturePayloadEmpty(t *testing.T) {
	_, err := DecodeEIP1559SignaturePayload(context.Background(), []byte{}, 1001)
	assert.Regexp(t, "FF22084.*TransactionType", err)
}

func TestRoundTripEIP1559Payload(t *testing.T) {

	txIn := Transaction{
		Nonce:                ethtypes.NewHexInteger64(3),
		GasLimit:             ethtypes.NewHexInteger64(40574),
		MaxPriorityFeePerGas: ethtypes.NewHexInteger64(505050),
		MaxFeePerGas:         ethtypes.NewHexInteger64(606060),
		To:                   ethtypes.MustNewAddress("0x497eedc4299dea2f2a364be10025d0ad0f702de3"),
		Data:                 ethtypes.MustNewHexBytes0xPrefix("0xfeedbeef"),
		Value:                ethtypes.NewHexInteger64(100000000),
	}
	abiData := txIn.SignaturePayloadEIP1559(1001).Bytes()

	txOut, err := DecodeEIP1559SignaturePayload(context.Background(), abiData, 1001)
	require.NoError(t, err)

	jsonIn, err := json.Marshal(txIn)
	require.NoError(t, err)
	jsonOut, err := json.Marshal(txOut)
	require.NoError(t, err)

	require.JSONEq(t, string(jsonIn), string(jsonOut))

}

func TestRecoverEIP1559BadChainID(t *testing.T) {
	_, _, err := RecoverEIP1559Transaction(context.Background(), append([]byte{TransactionType1559}, (rlp.List{
		rlp.WrapInt(big.NewInt(111)),
		rlp.WrapInt(big.NewInt(222)),
		rlp.WrapInt(big.NewInt(333)),
		rlp.WrapInt(big.NewInt(444)),
		rlp.WrapInt(big.NewInt(555)),
		rlp.WrapInt(big.NewInt(666)),
		rlp.WrapInt(big.NewInt(777)),
		rlp.WrapInt(big.NewInt(888)),
		rlp.WrapInt(big.NewInt(999)),
		rlp.WrapInt(big.NewInt(111)),
		rlp.WrapInt(big.NewInt(223)),
		rlp.WrapInt(big.NewInt(333)),
	}).Encode()...), 1001)
	assert.Regexp(t, "FF22086.*1,001.*111", err)
}

func TestRecoverEIP1559Signature(t *testing.T) {
	_, _, err := RecoverEIP1559Transaction(context.Background(), append([]byte{TransactionType1559}, (rlp.List{
		rlp.WrapInt(big.NewInt(1001)),
		rlp.WrapInt(big.NewInt(222)),
		rlp.WrapInt(big.NewInt(333)),
		rlp.WrapInt(big.NewInt(444)),
		rlp.WrapInt(big.NewInt(555)),
		rlp.WrapInt(big.NewInt(666)),
		rlp.WrapInt(big.NewInt(777)),
		rlp.WrapInt(big.NewInt(888)),
		rlp.WrapInt(big.NewInt(999)),
		rlp.WrapInt(big.NewInt(111)),
		rlp.WrapInt(big.NewInt(223)),
		rlp.WrapInt(big.NewInt(333)),
	}).Encode()...), 1001)
	assert.Regexp(t, "invalid", err)
}

// Vectors generated with go-ethereum v1.17.6 (types.SignSetCode, types.NewPragueSigner)
const (
	test7702SponsorKey = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	test7702SigHash    = "0x5b649adfc1b71ab7f322bb99caf88cf11c4369c5183c365192c4b66b5ab0cee3"
	test7702RawTx      = "0x04f8d282053907843b9aca008504a817c800830186a0945fbdb2315678afecb367f032d93f642f64180aa38084deadbeefc0f85ef85c8205399463c0c19a282a1b52b07dd5a65b58948a07dae32b0501a0cc3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6a06963e084f1d7a3e02ee153a65718e10d204a45bd7583be3f837f02f26e50d0ac01a0bdb1514e76c3aecd3853d606eb61931ddb0a6904e86f0e2aae591d79df840834a05107a430e7f2806134990ea6e76e346bb87fbaabe6d61114df01fd9a8854d354"
	test7702TxHash     = "0x1eb8719e44ed3d48695828012015af3e19d8c4fceb4a52cf7ad7b43daa57a145"
)

func newTest7702Transaction() *Transaction {
	return &Transaction{
		Nonce:                ethtypes.NewHexInteger64(7),
		MaxPriorityFeePerGas: ethtypes.NewHexInteger64(1000000000),
		MaxFeePerGas:         ethtypes.NewHexInteger64(20000000000),
		GasLimit:             ethtypes.NewHexInteger64(100000),
		To:                   ethtypes.MustNewAddress("0x5fbdb2315678afecb367f032d93f642f64180aa3"),
		Value:                ethtypes.NewHexInteger64(0),
		Data:                 ethtypes.MustNewHexBytes0xPrefix("0xdeadbeef"),
		AuthorizationList:    []*Authorization{newTestSignedAuthorization()},
	}
}

func newTest7702Sponsor(t *testing.T) *secp256k1.KeyPair {
	keypair, err := secp256k1.NewSecp256k1KeyPair(ethtypes.MustNewHexBytes0xPrefix(test7702SponsorKey))
	require.NoError(t, err)
	return keypair
}

func TestSignaturePayloadEIP7702Vector(t *testing.T) {
	sp, err := newTest7702Transaction().SignaturePayloadEIP7702(context.Background(), 1337)
	require.NoError(t, err)
	assert.Equal(t, TransactionType7702, sp.Bytes()[0])
	assert.Equal(t, test7702SigHash, sp.Hash().String())
}

func TestSignEIP7702Vector(t *testing.T) {
	raw, err := newTest7702Transaction().SignEIP7702(newTest7702Sponsor(t), 1337)
	require.NoError(t, err)
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())

	txHash := sha3.NewLegacyKeccak256()
	txHash.Write(raw)
	assert.Equal(t, test7702TxHash, ethtypes.HexBytes0xPrefix(txHash.Sum(nil)).String())
}

func TestSignPicks7702(t *testing.T) {
	raw, err := newTest7702Transaction().Sign(newTest7702Sponsor(t), 1337)
	require.NoError(t, err)
	assert.Equal(t, TransactionType7702, raw[0])
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())

	// An authorization list picks type 4 even with no EIP-1559 fees set
	txn := newTest7702Transaction()
	txn.MaxPriorityFeePerGas = nil
	txn.MaxFeePerGas = nil
	raw, err = txn.Sign(newTest7702Sponsor(t), 1337)
	require.NoError(t, err)
	assert.Equal(t, TransactionType7702, raw[0])
}

func TestBuild7702Errors(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(txn *Transaction)
		errMsg string
	}{
		{"nil authorization list", func(txn *Transaction) { txn.AuthorizationList = nil }, "FF22096.*authorizationList"},
		{"empty authorization list", func(txn *Transaction) { txn.AuthorizationList = []*Authorization{} }, "FF22096.*authorizationList"},
		{"nil to", func(txn *Transaction) { txn.To = nil }, "FF22096.*to"},
		{"nil authorization", func(txn *Transaction) { txn.AuthorizationList[0] = nil }, "FF22096.*FF22094"},
		{"authorization with nil r", func(txn *Transaction) { txn.AuthorizationList[0].R = nil }, "FF22096.*FF22094"},
		{"second authorization with bad yParity", func(txn *Transaction) {
			bad := newTestSignedAuthorization()
			bad.YParity = ethtypes.NewHexInteger64(2)
			txn.AuthorizationList = append(txn.AuthorizationList, bad)
		}, "FF22096.*FF22095"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			txn := newTest7702Transaction()
			tc.mutate(txn)

			_, err := txn.Build7702(ctx, 1337)
			assert.Regexp(t, tc.errMsg, err)

			_, err = txn.SignaturePayloadEIP7702(ctx, 1337)
			assert.Regexp(t, tc.errMsg, err)

			_, err = txn.SignEIP7702(newTest7702Sponsor(t), 1337)
			assert.Regexp(t, tc.errMsg, err)

			if len(txn.AuthorizationList) > 0 {
				// Sign only picks type 4 when there is an authorization list
				_, err = txn.Sign(newTest7702Sponsor(t), 1337)
				assert.Regexp(t, tc.errMsg, err)
			}
		})
	}
}

func TestSignEIP7702NilSigner(t *testing.T) {
	_, err := newTest7702Transaction().SignEIP7702(nil, 1337)
	assert.Regexp(t, "FF22064", err)
}

func TestSignEIP7702SignerError(t *testing.T) {
	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err := newTest7702Transaction().SignEIP7702(msn, 1337)
	assert.Regexp(t, "pop", err)
}

func TestFinalizeEIP7702WithSeparateSignature(t *testing.T) {
	ctx := context.Background()

	// The payload is built first, and the signature comes from somewhere else
	txn := newTest7702Transaction()
	sp, err := txn.SignaturePayloadEIP7702(ctx, 1337)
	require.NoError(t, err)
	sig, err := newTest7702Sponsor(t).SignDirect(sp.Hash())
	require.NoError(t, err)

	raw, err := txn.FinalizeEIP7702WithSignature(sp, sig)
	require.NoError(t, err)
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())

	// Finalizing again from the same payload gives the same bytes
	raw, err = txn.FinalizeEIP7702WithSignature(sp, sig)
	require.NoError(t, err)
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())
}

func TestFinalizeEIP7702BadSignatureV(t *testing.T) {
	txn := newTest7702Transaction()
	sp, err := txn.SignaturePayloadEIP7702(context.Background(), 1337)
	require.NoError(t, err)
	_, err = txn.FinalizeEIP7702WithSignature(sp, &secp256k1.SignatureData{
		V: big.NewInt(99),
		R: big.NewInt(1),
		S: big.NewInt(1),
	})
	// The error comes from secp256k1, which has no FF code for it
	assert.Regexp(t, "cannot recover Y-parity value from V = 99", err)
}

func TestFinalizeEIP7702YParity27And28(t *testing.T) {
	// yParity 28 is the same signature as yParity 1
	txn := newTest7702Transaction()
	txn.AuthorizationList[0].YParity = ethtypes.NewHexInteger64(28)
	raw, err := txn.SignEIP7702(newTest7702Sponsor(t), 1337)
	require.NoError(t, err)
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())

	// yParity 27 is the same signature as yParity 0
	txn0 := newTest7702Transaction()
	txn0.AuthorizationList[0].YParity = ethtypes.NewHexInteger64(0)
	raw0, err := txn0.SignEIP7702(newTest7702Sponsor(t), 1337)
	require.NoError(t, err)
	txn27 := newTest7702Transaction()
	txn27.AuthorizationList[0].YParity = ethtypes.NewHexInteger64(27)
	raw27, err := txn27.SignEIP7702(newTest7702Sponsor(t), 1337)
	require.NoError(t, err)
	assert.Equal(t, raw0, raw27)
	assert.NotEqual(t, raw, raw0)
}

// decodeTest7702RLP returns the 13 RLP items of the signed type-4 vector, for tests to change
func decodeTest7702RLP(t *testing.T) rlp.List {
	decoded, _, err := rlp.Decode(ethtypes.MustNewHexBytes0xPrefix(test7702RawTx)[1:])
	require.NoError(t, err)
	rlpList, ok := decoded.(rlp.List)
	require.True(t, ok)
	require.Len(t, rlpList, 13)
	return rlpList
}

func assertRecoveredTest7702(t *testing.T, signer *ethtypes.Address0xHex, tx *TransactionWithOriginalPayload) {
	assert.Equal(t, "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23", signer.String())

	jsonExpected, err := json.Marshal(newTest7702Transaction())
	require.NoError(t, err)
	jsonActual, err := json.Marshal(tx.Transaction)
	require.NoError(t, err)
	assert.JSONEq(t, string(jsonExpected), string(jsonActual))

	// The payload is the signed message, 0x04 then the RLP list with no signature
	payloadHash := sha3.NewLegacyKeccak256()
	payloadHash.Write(tx.Payload)
	assert.Equal(t, test7702SigHash, ethtypes.HexBytes0xPrefix(payloadHash.Sum(nil)).String())
}

func TestRecoverEIP7702Vector(t *testing.T) {
	ctx := context.Background()

	signer, tx, err := RecoverEIP7702Transaction(ctx, ethtypes.MustNewHexBytes0xPrefix(test7702RawTx), 1337)
	require.NoError(t, err)
	assertRecoveredTest7702(t, signer, tx)

	assert.Equal(t, "0x5fbdb2315678afecb367f032d93f642f64180aa3", tx.To.String())
	assert.Equal(t, int64(7), tx.Nonce.Int64())
	assert.Equal(t, int64(1000000000), tx.MaxPriorityFeePerGas.Int64())
	assert.Equal(t, int64(20000000000), tx.MaxFeePerGas.Int64())
	assert.Equal(t, int64(100000), tx.GasLimit.Int64())
	assert.Equal(t, int64(0), tx.Value.Int64())
	assert.Equal(t, "0xdeadbeef", tx.Data.String())
	assert.Nil(t, tx.GasPrice)

	require.Len(t, tx.AuthorizationList, 1)
	auth := tx.AuthorizationList[0]
	assert.Equal(t, int64(1337), auth.ChainID.Int64())
	assert.Equal(t, testAuthDelegate, auth.Address.String())
	assert.Equal(t, int64(5), auth.Nonce.Int64())
	assert.Equal(t, int64(1), auth.YParity.Int64())
	assert.Equal(t, testAuthR, auth.R.String())
	assert.Equal(t, testAuthS, auth.S.String())
	authority, err := auth.Recover(ctx)
	require.NoError(t, err)
	assert.Equal(t, testAuthAuthorityAddr, authority.String())
}

func TestRecoverRawTransaction7702(t *testing.T) {
	signer, tx, err := RecoverRawTransaction(context.Background(), ethtypes.MustNewHexBytes0xPrefix(test7702RawTx), 1337)
	require.NoError(t, err)
	assertRecoveredTest7702(t, signer, tx)
}

func TestRecoverEIP7702RoundTrip(t *testing.T) {
	// Two authorizations, a value and a zero nonce, so this is not the vector again
	txIn := newTest7702Transaction()
	txIn.Nonce = ethtypes.NewHexInteger64(0)
	txIn.Value = ethtypes.NewHexInteger64(12345)
	revoke := newTestSignedAuthorization()
	revoke.ChainID = ethtypes.NewHexInteger64(0)
	revoke.Address = ethtypes.MustNewAddress("0x0000000000000000000000000000000000000000")
	revoke.YParity = ethtypes.NewHexInteger64(0)
	txIn.AuthorizationList = append(txIn.AuthorizationList, revoke)

	sponsor := newTest7702Sponsor(t)
	raw, err := txIn.SignEIP7702(sponsor, 1337)
	require.NoError(t, err)

	signer, txOut, err := RecoverRawTransaction(context.Background(), raw, 1337)
	require.NoError(t, err)
	assert.Equal(t, sponsor.Address.String(), signer.String())

	jsonIn, err := json.Marshal(txIn)
	require.NoError(t, err)
	jsonOut, err := json.Marshal(txOut.Transaction)
	require.NoError(t, err)
	assert.JSONEq(t, string(jsonIn), string(jsonOut))

	sp, err := txIn.SignaturePayloadEIP7702(context.Background(), 1337)
	require.NoError(t, err)
	assert.Equal(t, sp.Bytes(), txOut.Payload)
}

func TestRecoverEIP7702TransactionEmpty(t *testing.T) {
	_, _, err := RecoverEIP7702Transaction(context.Background(), []byte{}, 1337)
	assert.Regexp(t, "FF22096.*TransactionType", err)

	// A type 2 prefix is not accepted here
	_, _, err = RecoverEIP7702Transaction(context.Background(), []byte{TransactionType1559}, 1337)
	assert.Regexp(t, "FF22096.*TransactionType", err)
}

func TestRecoverEIP7702WrongChain(t *testing.T) {
	_, _, err := RecoverEIP7702Transaction(context.Background(), ethtypes.MustNewHexBytes0xPrefix(test7702RawTx), 1)
	assert.Regexp(t, "FF22086.*expected=1 actual=1,337", err)

	_, _, err = RecoverRawTransaction(context.Background(), ethtypes.MustNewHexBytes0xPrefix(test7702RawTx), 1)
	assert.Regexp(t, "FF22086", err)
}

func TestRecoverEIP7702Truncated(t *testing.T) {
	// Every prefix of the vector is an error, and none of them panic
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test7702RawTx)
	for i := 0; i < len(rawTx); i++ {
		_, _, err := RecoverEIP7702Transaction(context.Background(), rawTx[0:i], 1337)
		assert.Regexp(t, "FF22096", err, "length %d", i)
	}
}

func TestRecoverEIP7702BadSignature(t *testing.T) {
	// A changed nonce recovers a different sender, not the sponsor
	rlpList := decodeTest7702RLP(t)
	rlpList[1] = rlp.WrapInt(big.NewInt(8))
	signer, _, err := RecoverEIP7702Transaction(context.Background(), append([]byte{TransactionType7702}, rlpList.Encode()...), 1337)
	require.NoError(t, err)
	assert.NotEqual(t, "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23", signer.String())

	// A y parity that is not 0 or 1
	rlpList = decodeTest7702RLP(t)
	rlpList[10] = rlp.WrapInt(big.NewInt(99))
	_, _, err = RecoverEIP7702Transaction(context.Background(), append([]byte{TransactionType7702}, rlpList.Encode()...), 1337)
	assert.Regexp(t, "invalid V value", err)
}

func TestRecoverEIP7702Malformed(t *testing.T) {
	authTuple := func(rlpList rlp.List) rlp.List {
		return rlpList[9].(rlp.List)[0].(rlp.List)
	}
	for _, tc := range []struct {
		name   string
		mutate func(rlpList rlp.List) rlp.Element
		errMsg string
	}{
		{"not a list", func(rlp.List) rlp.Element { return rlp.Data{0x01, 0x02} }, "FF22096.*not an RLP list"},
		{"empty list", func(rlp.List) rlp.Element { return rlp.List{} }, "FF22096.*EOF"},
		{"12 items with no authorization list", func(rlpList rlp.List) rlp.Element {
			return append(append(rlp.List{}, rlpList[0:9]...), rlpList[10:]...)
		}, "FF22096.*EOF"},
		{"no signature", func(rlpList rlp.List) rlp.Element { return rlpList[0:10] }, "FF22096.*EOF"},
		{"to is missing", func(rlpList rlp.List) rlp.Element {
			rlpList[5] = rlp.Data{}
			return rlpList
		}, "FF22096.*to"},
		{"to is a list", func(rlpList rlp.List) rlp.Element {
			rlpList[5] = rlp.List{}
			return rlpList
		}, "FF22096.*to"},
		{"authorization list is data", func(rlpList rlp.List) rlp.Element {
			rlpList[9] = rlp.Data(rlpList[9].Encode())
			return rlpList
		}, "FF22096.*authorizationList"},
		{"authorization list is empty", func(rlpList rlp.List) rlp.Element {
			rlpList[9] = rlp.List{}
			return rlpList
		}, "FF22096.*authorizationList"},
		{"authorization is data", func(rlpList rlp.List) rlp.Element {
			rlpList[9] = rlp.List{rlp.Data(authTuple(rlpList).Encode())}
			return rlpList
		}, "FF22096.*FF22094"},
		{"authorization with 5 items", func(rlpList rlp.List) rlp.Element {
			rlpList[9] = rlp.List{authTuple(rlpList)[0:5]}
			return rlpList
		}, "FF22096.*FF22097.*found 5"},
		{"authorization with 7 items", func(rlpList rlp.List) rlp.Element {
			rlpList[9] = rlp.List{append(append(rlp.List{}, authTuple(rlpList)...), rlp.Data{0x01})}
			return rlpList
		}, "FF22096.*FF22097.*found 7"},
		{"authorization item is a list", func(rlpList rlp.List) rlp.Element {
			tuple := append(rlp.List{}, authTuple(rlpList)...)
			tuple[2] = rlp.List{}
			rlpList[9] = rlp.List{tuple}
			return rlpList
		}, "FF22096.*FF22094"},
		{"second authorization is bad", func(rlpList rlp.List) rlp.Element {
			rlpList[9] = rlp.List{authTuple(rlpList), rlp.List{}}
			return rlpList
		}, "FF22096.*FF22097.*found 0"},
		{"signature y parity is a list", func(rlpList rlp.List) rlp.Element {
			rlpList[10] = rlp.List{}
			return rlpList
		}, "FF22096.*signature"},
		{"signature r is a list", func(rlpList rlp.List) rlp.Element {
			rlpList[11] = rlp.List{}
			return rlpList
		}, "FF22096.*signature"},
		{"signature r is 33 bytes", func(rlpList rlp.List) rlp.Element {
			rlpList[11] = append(rlp.Data{0x01}, rlpList[11].(rlp.Data)...)
			return rlpList
		}, "FF22096.*signature"},
		{"signature s is 33 bytes", func(rlpList rlp.List) rlp.Element {
			rlpList[12] = append(rlp.Data{0x01}, rlpList[12].(rlp.Data)...)
			return rlpList
		}, "FF22096.*signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawTx := append([]byte{TransactionType7702}, tc.mutate(decodeTest7702RLP(t)).Encode()...)

			_, _, err := RecoverEIP7702Transaction(context.Background(), rawTx, 1337)
			assert.Regexp(t, tc.errMsg, err)

			_, _, err = RecoverRawTransaction(context.Background(), rawTx, 1337)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}
