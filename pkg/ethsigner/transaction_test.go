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
	ffapi.CheckObjectDocumented(&BlobSidecar{})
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
	_, _, err := RecoverRawTransaction(context.Background(), []byte{0x05}, 1001)
	assert.Regexp(t, "FF22082.*0x05", err)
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
		rlp.WrapInt(big.NewInt(1)),
		rlp.WrapInt(big.NewInt(223)),
		rlp.WrapInt(big.NewInt(333)),
	}).Encode()...), 1001)
	assert.Regexp(t, "invalid", err)
}

func TestRecoverEIP1559BadYParityOrChainID(t *testing.T) {
	buildTx := func(chainID, yParity *big.Int) []byte {
		rlpList := rlp.List{rlp.WrapInt(chainID)}
		for i := 0; i < 8; i++ {
			rlpList = append(rlpList, rlp.WrapInt(big.NewInt(1)))
		}
		rlpList = append(rlpList, rlp.WrapInt(yParity), rlp.WrapInt(big.NewInt(223)), rlp.WrapInt(big.NewInt(333)))
		return append([]byte{TransactionType1559}, rlpList.Encode()...)
	}

	// 27 and 28 are legacy V values, a typed transaction only allows 0 or 1
	_, _, err := RecoverEIP1559Transaction(context.Background(), buildTx(big.NewInt(1001), big.NewInt(27)), 1001)
	assert.Regexp(t, "FF22084.*yParity must be 0 or 1", err)
	_, _, err = RecoverEIP1559Transaction(context.Background(), buildTx(big.NewInt(1001), new(big.Int).Lsh(big.NewInt(1), 64)), 1001)
	assert.Regexp(t, "FF22084.*yParity must be 0 or 1", err)

	// Must not be truncated to the right chain ID
	_, _, err = RecoverEIP1559Transaction(context.Background(), buildTx(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1001)), big.NewInt(0)), 1001)
	assert.Regexp(t, "FF22086", err)
}

// Vectors generated with go-ethereum v1.17.6 (types.SignSetCode, types.NewPragueSigner)
const (
	test7702SponsorKey  = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	test7702SponsorAddr = "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
	test7702SigHash     = "0x5b649adfc1b71ab7f322bb99caf88cf11c4369c5183c365192c4b66b5ab0cee3"
	test7702RawTx       = "0x04f8d282053907843b9aca008504a817c800830186a0945fbdb2315678afecb367f032d93f642f64180aa38084deadbeefc0f85ef85c8205399463c0c19a282a1b52b07dd5a65b58948a07dae32b0501a0cc3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6a06963e084f1d7a3e02ee153a65718e10d204a45bd7583be3f837f02f26e50d0ac01a0bdb1514e76c3aecd3853d606eb61931ddb0a6904e86f0e2aae591d79df840834a05107a430e7f2806134990ea6e76e346bb87fbaabe6d61114df01fd9a8854d354"
	test7702TxHash      = "0x1eb8719e44ed3d48695828012015af3e19d8c4fceb4a52cf7ad7b43daa57a145"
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

func keccak(b []byte) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)
	return ethtypes.HexBytes0xPrefix(h.Sum(nil)).String()
}

func TestSignEIP7702Vector(t *testing.T) {
	sponsor := newTest7702Sponsor(t)
	txn := newTest7702Transaction()

	sp, err := txn.SignaturePayloadEIP7702(context.Background(), 1337)
	require.NoError(t, err)
	assert.Equal(t, test7702SigHash, sp.Hash().String())

	raw, err := txn.SignEIP7702(sponsor, 1337)
	require.NoError(t, err)
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())
	assert.Equal(t, test7702TxHash, keccak(raw))

	// The signature can come from somewhere else
	sig, err := sponsor.SignDirect(sp.Hash())
	require.NoError(t, err)
	raw, err = txn.FinalizeEIP7702WithSignature(sp, sig)
	require.NoError(t, err)
	assert.Equal(t, test7702RawTx, ethtypes.HexBytes0xPrefix(raw).String())

	// An authorization list picks type 4, even with no EIP-1559 fees set
	txn.MaxPriorityFeePerGas = nil
	txn.MaxFeePerGas = nil
	raw, err = txn.Sign(sponsor, 1337)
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
		{"nil authorization list", func(txn *Transaction) { txn.AuthorizationList = nil }, "FF22098"},
		{"empty authorization list", func(txn *Transaction) { txn.AuthorizationList = []*Authorization{} }, "FF22098"},
		{"nil to", func(txn *Transaction) { txn.To = nil }, "FF22099"},
		{"nil authorization", func(txn *Transaction) { txn.AuthorizationList[0] = nil }, "FF22096.*FF22094"},
		{"second authorization with bad yParity", func(txn *Transaction) {
			bad := newTestSignedAuthorization()
			bad.YParity = ethtypes.NewHexInteger64(27)
			txn.AuthorizationList = append(txn.AuthorizationList, bad)
		}, "FF22096.*FF22095"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			txn := newTest7702Transaction()
			tc.mutate(txn)

			_, err := txn.SignaturePayloadEIP7702(ctx, 1337)
			assert.Regexp(t, tc.errMsg, err)

			_, err = txn.SignEIP7702(newTest7702Sponsor(t), 1337)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}

func TestSignEIP7702SignerErrors(t *testing.T) {
	_, err := newTest7702Transaction().SignEIP7702(nil, 1337)
	assert.Regexp(t, "FF22064", err)

	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err = newTest7702Transaction().SignEIP7702(msn, 1337)
	assert.Regexp(t, "pop", err)

	txn := newTest7702Transaction()
	sp, err := txn.SignaturePayloadEIP7702(context.Background(), 1337)
	require.NoError(t, err)
	_, err = txn.FinalizeEIP7702WithSignature(sp, &secp256k1.SignatureData{V: big.NewInt(99), R: big.NewInt(1), S: big.NewInt(1)})
	// The error comes from secp256k1, which has no FF code for it
	assert.Regexp(t, "cannot recover Y-parity value from V = 99", err)
}

// decodeTest7702RLP returns the 13 RLP items of the signed type-4 vector, for tests to change
func decodeTest7702RLP(t *testing.T) rlp.List {
	decoded, _, err := rlp.Decode(ethtypes.MustNewHexBytes0xPrefix(test7702RawTx)[1:])
	require.NoError(t, err)
	require.Len(t, decoded, 13)
	return decoded.(rlp.List)
}

func TestRecoverEIP7702Vector(t *testing.T) {
	ctx := context.Background()
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test7702RawTx)
	for name, recover := range map[string]func(context.Context, ethtypes.HexBytes0xPrefix, int64) (*ethtypes.Address0xHex, *TransactionWithOriginalPayload, error){
		"RecoverEIP7702Transaction": RecoverEIP7702Transaction,
		"RecoverRawTransaction":     RecoverRawTransaction,
	} {
		t.Run(name, func(t *testing.T) {
			signer, tx, err := recover(ctx, rawTx, 1337)
			require.NoError(t, err)
			assert.Equal(t, test7702SponsorAddr, signer.String())
			// The payload is the signed message, 0x04 then the RLP list with no signature
			assert.Equal(t, test7702SigHash, keccak(tx.Payload))

			jsonExpected, err := json.Marshal(newTest7702Transaction())
			require.NoError(t, err)
			jsonActual, err := json.Marshal(tx.Transaction)
			require.NoError(t, err)
			assert.JSONEq(t, string(jsonExpected), string(jsonActual))

			authority, err := tx.AuthorizationList[0].Recover(ctx)
			require.NoError(t, err)
			assert.Equal(t, testAuthAuthorityAddr, authority.String())
		})
	}
}

func TestRecoverEIP7702RoundTrip(t *testing.T) {
	// Two authorizations, a value and a zero nonce, so this is not the vector again
	txIn := newTest7702Transaction()
	txIn.Nonce = ethtypes.NewHexInteger64(0)
	txIn.Value = ethtypes.NewHexInteger64(12345)
	revoke := newTestSignedAuthorization()
	revoke.ChainID = ethtypes.NewHexInteger64(0)
	revoke.Address = ethtypes.MustNewAddress(zeroAddress)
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

	// A changed field recovers a different sender
	rlpList := decodeTest7702RLP(t)
	rlpList[1] = rlp.WrapInt(big.NewInt(8))
	signer, _, err = RecoverEIP7702Transaction(context.Background(), append([]byte{TransactionType7702}, rlpList.Encode()...), 1337)
	require.NoError(t, err)
	assert.NotEqual(t, test7702SponsorAddr, signer.String())
}

func TestRecoverEIP7702BadPrefixOrChain(t *testing.T) {
	ctx := context.Background()
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test7702RawTx)

	// Every prefix of the vector is an error, and none of them panic
	for i := 0; i < len(rawTx); i++ {
		_, _, err := RecoverEIP7702Transaction(ctx, rawTx[0:i], 1337)
		assert.Regexp(t, "FF22096", err, "length %d", i)
	}

	// A type 2 prefix is not accepted here
	_, _, err := RecoverEIP7702Transaction(ctx, []byte{TransactionType1559}, 1337)
	assert.Regexp(t, "FF22096.*TransactionType", err)

	_, _, err = RecoverEIP7702Transaction(ctx, rawTx, 1)
	assert.Regexp(t, "FF22086.*expected=1 actual=1337", err)
}

func TestRecoverEIP7702Malformed(t *testing.T) {
	authTuple := func(rlpList rlp.List) rlp.List {
		return rlpList[9].(rlp.List)[0].(rlp.List)
	}
	set := func(i int, e func(rlp.List) rlp.Element) func(rlp.List) rlp.Element {
		return func(rlpList rlp.List) rlp.Element {
			rlpList[i] = e(rlpList)
			return rlpList
		}
	}
	value := func(e rlp.Element) func(rlp.List) rlp.Element {
		return func(rlp.List) rlp.Element { return e }
	}
	prefixed := func(i int) func(rlp.List) rlp.Element {
		return func(rlpList rlp.List) rlp.Element { return append(rlp.Data{0x01}, rlpList[i].(rlp.Data)...) }
	}
	for _, tc := range []struct {
		name   string
		mutate func(rlpList rlp.List) rlp.Element
		errMsg string
	}{
		{"not a list", value(rlp.Data{0x01, 0x02}), "FF22096.*not an RLP list"},
		{"empty list", value(rlp.List{}), "FF22096.*EOF"},
		{"12 items with no authorization list", func(rlpList rlp.List) rlp.Element {
			return append(append(rlp.List{}, rlpList[0:9]...), rlpList[10:]...)
		}, "FF22096.*EOF"},
		{"no signature", func(rlpList rlp.List) rlp.Element { return rlpList[0:10] }, "FF22096.*EOF"},
		{"to is missing", set(5, value(rlp.Data{})), "FF22096.*to"},
		{"to is a list", set(5, value(rlp.List{})), "FF22096.*to"},
		{"authorization list is data", set(9, func(rlpList rlp.List) rlp.Element { return rlp.Data(rlpList[9].Encode()) }), "FF22096.*authorizationList"},
		{"authorization list is empty", set(9, value(rlp.List{})), "FF22096.*authorizationList"},
		{"second authorization is bad", set(9, func(rlpList rlp.List) rlp.Element {
			return rlp.List{authTuple(rlpList), rlp.List{}}
		}), "FF22096.*FF22097.*found 0"},
		{"signature y parity is a list", set(10, value(rlp.List{})), "FF22096.*signature"},
		// Must not be truncated to the right chain ID
		{"chain ID > int64", set(0, value(rlp.WrapInt(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1337))))), "FF22086"},
		{"signature y parity is 99", set(10, value(rlp.WrapInt(big.NewInt(99)))), "FF22096.*signature"},
		// 27 and 28 are legacy V values, a typed transaction only allows 0 or 1
		{"signature y parity is 27", set(10, value(rlp.WrapInt(big.NewInt(27)))), "FF22096.*signature"},
		{"signature r is a list", set(11, value(rlp.List{})), "FF22096.*signature"},
		{"signature r is 33 bytes", set(11, prefixed(11)), "FF22096.*signature"},
		{"signature s is 33 bytes", set(12, prefixed(12)), "FF22096.*signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawTx := append([]byte{TransactionType7702}, tc.mutate(decodeTest7702RLP(t)).Encode()...)

			_, _, err := RecoverEIP7702Transaction(context.Background(), rawTx, 1337)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}

// Vectors generated with go-ethereum v1.17.6 (types.BlobTx, types.SignNewTx, types.LatestSignerForChainID).
// The key is test7702SponsorKey. The two hashes are kzg4844.CalcBlobHashV1 of testBlobCommitment0 and 1.
const (
	test4844BlobHash0 = "0x010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014"
	test4844BlobHash1 = "0x01fca59873591e33092ba847dd67e12f2b96f8ad696e7f60583fc9d7c676706a"
	test4844SigHash   = "0x072b9508c1675fefbb29ee58817c5a40cef54734882eb1611054d6d40e321fb0"
	test4844RawTx     = "0x03f8bd82053907843b9aca008504a817c800830186a0945fbdb2315678afecb367f032d93f642f64180aa382303984deadbeefc084b2d05e00f842a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014a001fca59873591e33092ba847dd67e12f2b96f8ad696e7f60583fc9d7c676706a01a0df4e72b9b2dd5742e679b94130e3a964f295d801c0e8b1556cdd166600a7c280a0487da97696ed673cbf1689815608821e1789adfe5d7af8132b020d0c1f238617"
	test4844TxHash    = "0xf96899dc78e3fe0b47c0e82f6fb3b920a8f78c4d8dc5474c32d144e9ec46fa18"
)

func newTest4844Transaction() *Transaction {
	return &Transaction{
		Nonce:                ethtypes.NewHexInteger64(7),
		MaxPriorityFeePerGas: ethtypes.NewHexInteger64(1000000000),
		MaxFeePerGas:         ethtypes.NewHexInteger64(20000000000),
		GasLimit:             ethtypes.NewHexInteger64(100000),
		To:                   ethtypes.MustNewAddress("0x5fbdb2315678afecb367f032d93f642f64180aa3"),
		Value:                ethtypes.NewHexInteger64(12345),
		Data:                 ethtypes.MustNewHexBytes0xPrefix("0xdeadbeef"),
		MaxFeePerBlobGas:     ethtypes.NewHexInteger64(3000000000),
		BlobVersionedHashes: []ethtypes.HexBytes0xPrefix{
			ethtypes.MustNewHexBytes0xPrefix(test4844BlobHash0),
			ethtypes.MustNewHexBytes0xPrefix(test4844BlobHash1),
		},
	}
}

func TestSignEIP4844Vector(t *testing.T) {
	sender := newTest7702Sponsor(t)
	txn := newTest4844Transaction()

	sp, err := txn.SignaturePayloadEIP4844(context.Background(), 1337)
	require.NoError(t, err)
	assert.Equal(t, test4844SigHash, sp.Hash().String())

	raw, err := txn.SignEIP4844(sender, 1337)
	require.NoError(t, err)
	assert.Equal(t, test4844RawTx, ethtypes.HexBytes0xPrefix(raw).String())
	assert.Equal(t, test4844TxHash, keccak(raw))

	// The signature can come from somewhere else
	sig, err := sender.SignDirect(sp.Hash())
	require.NoError(t, err)
	raw, err = txn.FinalizeEIP4844WithSignature(sp, sig)
	require.NoError(t, err)
	assert.Equal(t, test4844RawTx, ethtypes.HexBytes0xPrefix(raw).String())

	// Blob hashes pick type 3, even with no EIP-1559 fees set
	txn.MaxPriorityFeePerGas = nil
	txn.MaxFeePerGas = nil
	raw, err = txn.Sign(sender, 1337)
	require.NoError(t, err)
	assert.Equal(t, TransactionTypeBlob, raw[0])

	// No transaction type has both blobs and an authorization list
	txn.AuthorizationList = []*Authorization{newTestSignedAuthorization()}
	_, err = txn.Sign(sender, 1337)
	assert.Regexp(t, "FF22105", err)
}

func TestBuild4844Errors(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(txn *Transaction)
		errMsg string
	}{
		{"nil blob hashes", func(txn *Transaction) { txn.BlobVersionedHashes = nil }, "FF22101"},
		{"empty blob hashes", func(txn *Transaction) { txn.BlobVersionedHashes = []ethtypes.HexBytes0xPrefix{} }, "FF22101"},
		{"nil to", func(txn *Transaction) { txn.To = nil }, "FF22102"},
		{"31 byte hash", func(txn *Transaction) { txn.BlobVersionedHashes[0] = txn.BlobVersionedHashes[0][0:31] }, "FF22103.*index 0"},
		{"33 byte hash", func(txn *Transaction) { txn.BlobVersionedHashes[0] = append(txn.BlobVersionedHashes[0], 0x00) }, "FF22103.*index 0"},
		{"second hash with version 0x02", func(txn *Transaction) { txn.BlobVersionedHashes[1][0] = 0x02 }, "FF22103.*index 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			txn := newTest4844Transaction()
			tc.mutate(txn)

			_, err := txn.SignaturePayloadEIP4844(ctx, 1337)
			assert.Regexp(t, tc.errMsg, err)

			_, err = txn.SignEIP4844(newTest7702Sponsor(t), 1337)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}

func TestSignEIP4844SignerErrors(t *testing.T) {
	_, err := newTest4844Transaction().SignEIP4844(nil, 1337)
	assert.Regexp(t, "FF22064", err)

	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err = newTest4844Transaction().SignEIP4844(msn, 1337)
	assert.Regexp(t, "pop", err)

	txn := newTest4844Transaction()
	sp, err := txn.SignaturePayloadEIP4844(context.Background(), 1337)
	require.NoError(t, err)
	_, err = txn.FinalizeEIP4844WithSignature(sp, &secp256k1.SignatureData{V: big.NewInt(99), R: big.NewInt(1), S: big.NewInt(1)})
	assert.Regexp(t, "cannot recover Y-parity value from V = 99", err)
}

// decodeTest4844RLP returns the 14 RLP items of the signed type-3 vector, for tests to change
func decodeTest4844RLP(t *testing.T) rlp.List {
	decoded, _, err := rlp.Decode(ethtypes.MustNewHexBytes0xPrefix(test4844RawTx)[1:])
	require.NoError(t, err)
	require.Len(t, decoded, 14)
	return decoded.(rlp.List)
}

// assertTest4844Recovered checks a recover result against the type-3 vector
func assertTest4844Recovered(t *testing.T, signer *ethtypes.Address0xHex, tx *TransactionWithOriginalPayload) {
	assert.Equal(t, test7702SponsorAddr, signer.String())
	// The payload is the signed message, 0x03 then the RLP list with no signature
	assert.Equal(t, test4844SigHash, keccak(tx.Payload))
	jsonCompare(t, newTest4844Transaction(), tx.Transaction)
}

func TestRecoverEIP4844Vector(t *testing.T) {
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test4844RawTx)
	for name, recover := range map[string]func(context.Context, ethtypes.HexBytes0xPrefix, int64) (*ethtypes.Address0xHex, *TransactionWithOriginalPayload, error){
		"RecoverEIP4844Transaction": RecoverEIP4844Transaction,
		"RecoverRawTransaction":     RecoverRawTransaction,
	} {
		t.Run(name, func(t *testing.T) {
			signer, tx, err := recover(context.Background(), rawTx, 1337)
			require.NoError(t, err)
			assertTest4844Recovered(t, signer, tx)
		})
	}

	// A changed field recovers a different sender
	rlpList := decodeTest4844RLP(t)
	rlpList[9] = rlp.WrapInt(big.NewInt(3000000001))
	signer, _, err := RecoverEIP4844Transaction(context.Background(), append([]byte{TransactionType4844}, rlpList.Encode()...), 1337)
	require.NoError(t, err)
	assert.NotEqual(t, test7702SponsorAddr, signer.String())
}

func TestRecoverEIP4844BadPrefixOrChain(t *testing.T) {
	ctx := context.Background()
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test4844RawTx)

	// Every prefix of the vector is an error, and none of them panic
	for i := 0; i < len(rawTx); i++ {
		_, _, err := RecoverEIP4844Transaction(ctx, rawTx[0:i], 1337)
		assert.Regexp(t, "FF22100", err, "length %d", i)
	}

	// A type 4 prefix is not accepted here
	_, _, err := RecoverEIP4844Transaction(ctx, []byte{TransactionType7702}, 1337)
	assert.Regexp(t, "FF22100.*TransactionType", err)

	_, _, err = RecoverEIP4844Transaction(ctx, rawTx, 1)
	assert.Regexp(t, "FF22086.*expected=1 actual=1337", err)
}

func TestRecoverEIP4844Malformed(t *testing.T) {
	set := func(i int, e rlp.Element) func(rlp.List) rlp.Element {
		return func(rlpList rlp.List) rlp.Element {
			rlpList[i] = e
			return rlpList
		}
	}
	setHashes := func(mutate func(hashes rlp.List) rlp.Element) func(rlp.List) rlp.Element {
		return func(rlpList rlp.List) rlp.Element {
			rlpList[10] = mutate(rlpList[10].(rlp.List))
			return rlpList
		}
	}
	prefixed := func(i int) func(rlp.List) rlp.Element {
		return func(rlpList rlp.List) rlp.Element {
			rlpList[i] = append(rlp.Data{0x01}, rlpList[i].(rlp.Data)...)
			return rlpList
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(rlpList rlp.List) rlp.Element
		errMsg string
	}{
		{"not a list", func(rlp.List) rlp.Element { return rlp.Data{0x01, 0x02} }, "FF22100.*not an RLP list"},
		{"empty list", func(rlp.List) rlp.Element { return rlp.List{} }, "FF22100.*EOF"},
		{"13 items with no blob hashes", func(rlpList rlp.List) rlp.Element {
			return append(append(rlp.List{}, rlpList[0:10]...), rlpList[11:]...)
		}, "FF22100.*EOF"},
		{"no signature", func(rlpList rlp.List) rlp.Element { return rlpList[0:11] }, "FF22100.*EOF"},
		// Must not be truncated to the right chain ID
		{"chain ID > int64", set(0, rlp.WrapInt(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1337)))), "FF22086"},
		{"to is missing", set(5, rlp.Data{}), "FF22100.*to"},
		{"to is a list", set(5, rlp.List{}), "FF22100.*to"},
		{"blob hashes is data", setHashes(func(hashes rlp.List) rlp.Element { return rlp.Data(hashes.Encode()) }), "FF22100.*blobVersionedHashes"},
		{"blob hashes is empty", setHashes(func(rlp.List) rlp.Element { return rlp.List{} }), "FF22100.*blobVersionedHashes"},
		{"blob hash is a list", setHashes(func(hashes rlp.List) rlp.Element { return rlp.List{rlp.List{hashes[0]}} }), "FF22100.*FF22103.*index 0"},
		{"second blob hash is 31 bytes", setHashes(func(hashes rlp.List) rlp.Element {
			return rlp.List{hashes[0], hashes[1].(rlp.Data)[0:31]}
		}), "FF22100.*FF22103.*index 1"},
		{"blob hash with version 0x00", setHashes(func(hashes rlp.List) rlp.Element {
			return rlp.List{append(rlp.Data{0x00}, hashes[0].(rlp.Data)[1:]...)}
		}), "FF22100.*FF22103.*index 0"},
		{"signature y parity is a list", set(11, rlp.List{}), "FF22100.*signature"},
		{"signature y parity is 2", set(11, rlp.WrapInt(big.NewInt(2))), "FF22100.*signature"},
		// 27 and 28 are legacy V values, a typed transaction only allows 0 or 1
		{"signature y parity is 28", set(11, rlp.WrapInt(big.NewInt(28))), "FF22100.*signature"},
		{"signature r is a list", set(12, rlp.List{}), "FF22100.*signature"},
		{"signature r is 33 bytes", prefixed(12), "FF22100.*signature"},
		{"signature s is 33 bytes", prefixed(13), "FF22100.*signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawTx := append([]byte{TransactionType4844}, tc.mutate(decodeTest4844RLP(t)).Encode()...)

			_, _, err := RecoverEIP4844Transaction(context.Background(), rawTx, 1337)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}
