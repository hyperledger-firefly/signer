// Copyright © 2026 Kaleido, Inc.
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
	"encoding/json"
	"math/big"
	"testing"

	"github.com/hyperledger-firefly/signer/pkg/ethtypes"
	"github.com/hyperledger-firefly/signer/pkg/rlp"
	"github.com/hyperledger-firefly/signer/pkg/secp256k1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Vectors generated with go-ethereum v1.17.6 (types.SignSetCode)
const (
	testAuthAuthorityKey  = "0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63"
	testAuthAuthorityAddr = "0xfe3b557e8fb62b89f4916b721be55ceb828dbd73"
	testAuthDelegate      = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"
	testAuthHash          = "0x94914301daa9a2305621cfd73d3f7e11f95345bd2e89158c968fb2ec614e579e"
	testAuthHashChainZero = "0x68963f8090ab14602fbde2d3c1403cb9dbeea6c048360899f4c65f451cc9a62e"
	testAuthHashRevoke    = "0x5b1fa943bd84fa2980d1b4da19fd1497fc436ed855003ee5ba766351e8a333c7"
	testAuthR             = "0xcc3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6"
	testAuthS             = "0x6963e084f1d7a3e02ee153a65718e10d204a45bd7583be3f837f02f26e50d0ac"
	// The signed tuple as it appears inside the type-4 transaction vector
	testAuthSignedRLP = "0xf85c8205399463c0c19a282a1b52b07dd5a65b58948a07dae32b0501a0cc3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6a06963e084f1d7a3e02ee153a65718e10d204a45bd7583be3f837f02f26e50d0ac"
	zeroAddress       = "0x0000000000000000000000000000000000000000"
)

func newTestUnsignedAuthorization() *Authorization {
	return &Authorization{
		ChainID: ethtypes.NewHexInteger64(1337),
		Address: ethtypes.MustNewAddress(testAuthDelegate),
		Nonce:   ethtypes.NewHexInteger64(5),
	}
}

func newTestSignedAuthorization() *Authorization {
	a := newTestUnsignedAuthorization()
	a.YParity = ethtypes.NewHexInteger64(1)
	a.R = newTestHexInteger(testAuthR)
	a.S = newTestHexInteger(testAuthS)
	return a
}

func newTestHexInteger(hex string) *ethtypes.HexInteger {
	i, ok := new(big.Int).SetString(hex, 0)
	if !ok {
		panic("bad hex integer " + hex)
	}
	return ethtypes.NewHexInteger(i)
}

func TestAuthorizationSignaturePayloadVectors(t *testing.T) {
	for name, tc := range map[string]struct {
		auth *Authorization
		hash string
	}{
		"unsigned": {newTestUnsignedAuthorization(), testAuthHash},
		// The signature is not part of the payload
		"signed":     {newTestSignedAuthorization(), testAuthHash},
		"chain zero": {&Authorization{ChainID: ethtypes.NewHexInteger64(0), Address: ethtypes.MustNewAddress(testAuthDelegate), Nonce: ethtypes.NewHexInteger64(5)}, testAuthHashChainZero},
		"revoke":     {&Authorization{ChainID: ethtypes.NewHexInteger64(1337), Address: ethtypes.MustNewAddress(zeroAddress), Nonce: ethtypes.NewHexInteger64(6)}, testAuthHashRevoke},
	} {
		t.Run(name, func(t *testing.T) {
			hash, err := tc.auth.SignaturePayload(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tc.hash, hash.String())
		})
	}
}

func TestAuthorizationRecover(t *testing.T) {
	ctx := context.Background()
	a := newTestSignedAuthorization()
	addr, err := a.Recover(ctx)
	require.NoError(t, err)
	assert.Equal(t, testAuthAuthorityAddr, addr.String())

	// Signing the payload with the authority key gives the vector signature
	keypair, err := secp256k1.NewSecp256k1KeyPair(ethtypes.MustNewHexBytes0xPrefix(testAuthAuthorityKey))
	require.NoError(t, err)
	hash, err := a.SignaturePayload(ctx)
	require.NoError(t, err)
	sig, err := keypair.SignDirect(hash)
	require.NoError(t, err)
	assert.Equal(t, int64(28), sig.V.Int64())
	assert.Equal(t, testAuthR, ethtypes.HexBytes0xPrefix(sig.R.Bytes()).String())
	assert.Equal(t, testAuthS, ethtypes.HexBytes0xPrefix(sig.S.Bytes()).String())

	// The other parity recovers a different address
	a.YParity = ethtypes.NewHexInteger64(0)
	addr0, err := a.Recover(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, addr.String(), addr0.String())
}

func TestAuthorizationBuildRLP(t *testing.T) {
	ctx := context.Background()

	rlpList, err := newTestSignedAuthorization().buildRLP(ctx, true)
	require.NoError(t, err)
	assert.Equal(t, testAuthSignedRLP, ethtypes.HexBytes0xPrefix(rlpList.Encode()).String())

	rlpList, err = newTestSignedAuthorization().buildRLP(ctx, false)
	require.NoError(t, err)
	assert.Len(t, rlpList, 3)

	// yParity 0 is the empty RLP integer, and r and s lose their leading zeros
	a := newTestSignedAuthorization()
	a.YParity = ethtypes.NewHexInteger64(0)
	a.R = newTestHexInteger("0x0000000000000000000000000000000000000000000000000000000000001234")
	a.S = newTestHexInteger("0x00ff")
	rlpList, err = a.buildRLP(ctx, true)
	require.NoError(t, err)
	assert.Equal(t, rlp.Data{}, rlpList[3])
	assert.Equal(t, rlp.Data{0x12, 0x34}, rlpList[4])
	assert.Equal(t, rlp.Data{0xff}, rlpList[5])

	// The largest uint64 nonce is fine
	a.Nonce = ethtypes.NewHexIntegerU64(^uint64(0))
	_, err = a.buildRLP(ctx, true)
	assert.NoError(t, err)
}

func TestAuthorizationInvalidFields(t *testing.T) {
	ctx := context.Background()
	over256 := ethtypes.NewHexInteger(new(big.Int).Lsh(big.NewInt(1), 256))

	// Fields that are part of the signing payload fail every method
	for name, tc := range map[string]struct {
		mutate func(a *Authorization)
		errMsg string
	}{
		"nil chainId":       {func(a *Authorization) { a.ChainID = nil }, "FF22094.*chainId"},
		"negative chainId":  {func(a *Authorization) { a.ChainID = ethtypes.NewHexInteger64(-1) }, "FF22094.*chainId"},
		"chainId > uint256": {func(a *Authorization) { a.ChainID = over256 }, "FF22094.*chainId"},
		"nil address":       {func(a *Authorization) { a.Address = nil }, "FF22094.*address"},
		"nil nonce":         {func(a *Authorization) { a.Nonce = nil }, "FF22094.*nonce"},
		"negative nonce":    {func(a *Authorization) { a.Nonce = ethtypes.NewHexInteger64(-1) }, "FF22094.*nonce"},
		"nonce > uint64":    {func(a *Authorization) { a.Nonce = ethtypes.NewHexInteger(new(big.Int).Lsh(big.NewInt(1), 64)) }, "FF22094.*nonce"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestSignedAuthorization()
			tc.mutate(a)
			_, err := a.SignaturePayload(ctx)
			assert.Regexp(t, tc.errMsg, err)
			_, err = a.Recover(ctx)
			assert.Regexp(t, tc.errMsg, err)
			_, err = a.buildRLP(ctx, true)
			assert.Regexp(t, tc.errMsg, err)
		})
	}

	// Signature fields only fail Recover and the signed RLP
	for name, tc := range map[string]struct {
		mutate func(a *Authorization)
		errMsg string
	}{
		"nil yParity": {func(a *Authorization) { a.YParity = nil }, "FF22094.*yParity"},
		// 27 and 28 are legacy V values (digest:rs+27 in a key manager), not a yParity
		"yParity 27":       {func(a *Authorization) { a.YParity = ethtypes.NewHexInteger64(27) }, "FF22095.*expected 0 or 1"},
		"yParity 28":       {func(a *Authorization) { a.YParity = ethtypes.NewHexInteger64(28) }, "FF22095"},
		"yParity 2":        {func(a *Authorization) { a.YParity = ethtypes.NewHexInteger64(2) }, "FF22095"},
		"negative yParity": {func(a *Authorization) { a.YParity = ethtypes.NewHexInteger64(-1) }, "FF22095"},
		// Must not be truncated to a valid value
		"yParity > int64": {func(a *Authorization) {
			a.YParity = ethtypes.NewHexInteger(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1)))
		}, "FF22095"},
		"nil r":        {func(a *Authorization) { a.R = nil }, "FF22094.*r missing"},
		"zero r":       {func(a *Authorization) { a.R = ethtypes.NewHexInteger64(0) }, "FF22094.*r missing"},
		"negative r":   {func(a *Authorization) { a.R = ethtypes.NewHexInteger64(-1) }, "FF22094.*r missing"},
		"r > 32 bytes": {func(a *Authorization) { a.R = over256 }, "FF22094.*r missing"},
		"nil s":        {func(a *Authorization) { a.S = nil }, "FF22094.*s missing"},
		"zero s":       {func(a *Authorization) { a.S = ethtypes.NewHexInteger64(0) }, "FF22094.*s missing"},
		"negative s":   {func(a *Authorization) { a.S = ethtypes.NewHexInteger64(-1) }, "FF22094.*s missing"},
		"s > 32 bytes": {func(a *Authorization) { a.S = over256 }, "FF22094.*s greater than secp256k1n/2"},
		// EIP-7702 requires a low s, the chain skips an authorization with s > secp256k1n/2
		"s > secp256k1n/2": {func(a *Authorization) {
			a.S = ethtypes.NewHexInteger(new(big.Int).Add(secp256k1HalfN, big.NewInt(1)))
		}, "FF22094.*s greater than secp256k1n/2"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestSignedAuthorization()
			tc.mutate(a)
			_, err := a.SignaturePayload(ctx)
			assert.NoError(t, err)
			_, err = a.Recover(ctx)
			assert.Regexp(t, tc.errMsg, err)
			_, err = a.buildRLP(ctx, true)
			assert.Regexp(t, tc.errMsg, err)
		})
	}

	var nilAuth *Authorization
	_, err := nilAuth.Recover(ctx)
	assert.Regexp(t, "FF22094.*authorization missing", err)

	// A value that is not a valid signature fails in the recover itself
	a := newTestSignedAuthorization()
	a.R = newTestHexInteger("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
	_, err = a.Recover(ctx)
	assert.Error(t, err)
}

func TestAuthorizationJSON(t *testing.T) {
	// The signature fields are left out before signing
	b, err := json.Marshal(newTestUnsignedAuthorization())
	require.NoError(t, err)
	assert.JSONEq(t, `{"chainId":"0x539","address":"`+testAuthDelegate+`","nonce":"0x5"}`, string(b))

	// r has a leading zero nibble. go-ethereum rejects a padded quantity like "0x0a..."
	a := newTestSignedAuthorization()
	a.R = newTestHexInteger("0x0a3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6")
	b, err = json.Marshal(a)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"chainId": "0x539",
		"address": "`+testAuthDelegate+`",
		"nonce": "0x5",
		"yParity": "0x1",
		"r": "0xa3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6",
		"s": "`+testAuthS+`"
	}`, string(b))

	var a2 Authorization
	require.NoError(t, json.Unmarshal(b, &a2))
	assert.Equal(t, a, &a2)

	// go-ethereum prints r and s as minimal quantities, which can have an odd number of digits
	var a3 Authorization
	require.NoError(t, json.Unmarshal([]byte(`{"r":"0xabc","s":"0x0abc"}`), &a3))
	assert.Equal(t, int64(0xabc), a3.R.Int64())
	assert.Equal(t, int64(0xabc), a3.S.Int64())
}

func TestAuthorizationFromRLPRoundTrip(t *testing.T) {
	ctx := context.Background()

	decoded, _, err := rlp.Decode(ethtypes.MustNewHexBytes0xPrefix(testAuthSignedRLP))
	require.NoError(t, err)
	a, err := authorizationFromRLP(ctx, decoded)
	require.NoError(t, err)
	assert.Equal(t, newTestSignedAuthorization(), a)

	// Zero values survive the round trip (chainId 0, revoke, nonce 0, yParity 0)
	zeros := &Authorization{
		ChainID: ethtypes.NewHexInteger64(0),
		Address: ethtypes.MustNewAddress(zeroAddress),
		Nonce:   ethtypes.NewHexInteger64(0),
		YParity: ethtypes.NewHexInteger64(0),
		R:       newTestHexInteger(testAuthR),
		S:       newTestHexInteger(testAuthS),
	}
	rlpList, err := zeros.buildRLP(ctx, true)
	require.NoError(t, err)
	a, err = authorizationFromRLP(ctx, rlpList)
	require.NoError(t, err)
	rlpList2, err := a.buildRLP(ctx, true)
	require.NoError(t, err)
	assert.Equal(t, rlpList.Encode(), rlpList2.Encode())

	// Decoding does not check yParity, Recover does
	rlpList[3] = rlp.WrapInt(big.NewInt(27))
	a, err = authorizationFromRLP(ctx, rlpList)
	require.NoError(t, err)
	assert.Equal(t, int64(27), a.YParity.Int64())
}

func TestAuthorizationFromRLPErrors(t *testing.T) {
	ctx := context.Background()
	good, err := newTestSignedAuthorization().buildRLP(ctx, true)
	require.NoError(t, err)
	withItem := func(i int, e rlp.Element) rlp.List {
		bad := append(rlp.List{}, good...)
		bad[i] = e
		return bad
	}

	for name, tc := range map[string]struct {
		input  rlp.Element
		errMsg string
	}{
		"nil":                  {nil, "FF22094.*not an RLP list"},
		"data":                 {rlp.Data{0x01}, "FF22094.*not an RLP list"},
		"empty list":           {rlp.List{}, "FF22097.*found 0"},
		"5 items":              {good[0:5], "FF22097.*found 5"},
		"7 items":              {append(append(rlp.List{}, good...), rlp.Data{0x01}), "FF22097.*found 7"},
		"nil item":             {withItem(0, nil), "FF22094.*not RLP data"},
		"list item":            {withItem(5, rlp.List{}), "FF22094.*not RLP data"},
		"address not 20 bytes": {withItem(1, rlp.Data{0x01, 0x02}), "FF22094.*address"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := authorizationFromRLP(ctx, tc.input)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}
