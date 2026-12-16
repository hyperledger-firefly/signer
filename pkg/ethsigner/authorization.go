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
	"math/big"

	btcec "github.com/btcsuite/btcd/btcec/v2" // ISC licensed
	"github.com/hyperledger-firefly/common/pkg/i18n"
	"github.com/hyperledger-firefly/signer/internal/signermsgs"
	"github.com/hyperledger-firefly/signer/pkg/ethtypes"
	"github.com/hyperledger-firefly/signer/pkg/rlp"
	"github.com/hyperledger-firefly/signer/pkg/secp256k1"
	"golang.org/x/crypto/sha3"
)

// authorizationSignaturePrefix is the EIP-7702 prefix byte of the authorization signing payload
const authorizationSignaturePrefix byte = 0x05

// secp256k1HalfN is secp256k1n/2. EIP-7702 requires s <= secp256k1n/2
var secp256k1HalfN = new(big.Int).Rsh(btcec.S256().N, 1)

// Authorization is one entry of the authorization list of an EIP-7702 (type 4) transaction.
// The authority (the account that gets the delegation) signs chainId, address and nonce.
type Authorization struct {
	ChainID *ethtypes.HexInteger   `ffstruct:"EthAuthorization" json:"chainId"`
	Address *ethtypes.Address0xHex `ffstruct:"EthAuthorization" json:"address"`
	Nonce   *ethtypes.HexInteger   `ffstruct:"EthAuthorization" json:"nonce"`
	YParity *ethtypes.HexInteger   `ffstruct:"EthAuthorization" json:"yParity,omitempty"`
	R       *ethtypes.HexInteger   `ffstruct:"EthAuthorization" json:"r,omitempty"`
	S       *ethtypes.HexInteger   `ffstruct:"EthAuthorization" json:"s,omitempty"`
}

// SignaturePayload returns the hash the authority signs:
// keccak256(0x05 || rlp([chain_id, address, nonce]))
func (a *Authorization) SignaturePayload(ctx context.Context) (ethtypes.HexBytes0xPrefix, error) {
	rlpList, err := a.buildRLP(ctx, false)
	if err != nil {
		return nil, err
	}
	msgHash := sha3.NewLegacyKeccak256()
	msgHash.Write([]byte{authorizationSignaturePrefix})
	msgHash.Write(rlpList.Encode())
	return msgHash.Sum(nil), nil
}

// Recover returns the authority that signed this authorization.
func (a *Authorization) Recover(ctx context.Context) (*ethtypes.Address0xHex, error) {
	hash, err := a.SignaturePayload(ctx)
	if err != nil {
		return nil, err
	}
	yParity, r, s, err := a.signature(ctx)
	if err != nil {
		return nil, err
	}
	sig := &secp256k1.SignatureData{
		V: big.NewInt(yParity),
		R: new(big.Int).SetBytes(r),
		S: new(big.Int).SetBytes(s),
	}
	return sig.RecoverDirect(hash, 0)
}

// signature validates the signature fields. It returns yParity as 0 or 1, and
// r and s with leading zeros removed.
func (a *Authorization) signature(ctx context.Context) (yParity int64, r, s []byte, err error) {
	if a.YParity == nil {
		return 0, nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "yParity missing")
	}
	// The legacy V values 27 and 28 are not a yParity
	if !a.YParity.BigInt().IsInt64() || (a.YParity.Int64() != 0 && a.YParity.Int64() != 1) {
		return 0, nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorizationYParity, a.YParity)
	}
	// A zero r or s is the same as missing
	if a.R == nil || a.R.BigInt().Sign() <= 0 || a.R.BigInt().BitLen() > 256 {
		return 0, nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "r missing or longer than 32 bytes")
	}
	if a.S == nil || a.S.BigInt().Sign() <= 0 {
		return 0, nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "s missing")
	}
	if a.S.BigInt().Cmp(secp256k1HalfN) > 0 {
		return 0, nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "s greater than secp256k1n/2")
	}
	return a.YParity.Int64(), a.R.BigInt().Bytes(), a.S.BigInt().Bytes(), nil
}

// buildRLP returns [chain_id, address, nonce], with [y_parity, r, s] added when
// withSignature is set. Missing or out of range fields give an error.
func (a *Authorization) buildRLP(ctx context.Context, withSignature bool) (rlp.List, error) {
	if a == nil {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "authorization missing")
	}
	if a.ChainID == nil || a.ChainID.BigInt().Sign() < 0 || a.ChainID.BigInt().BitLen() > 256 {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "chainId missing or not a uint256")
	}
	// Revoke is an explicit zero address. A nil address would encode as empty data.
	if a.Address == nil {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "address missing")
	}
	if a.Nonce == nil || !a.Nonce.BigInt().IsUint64() {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "nonce missing or not a uint64")
	}
	rlpList := make(rlp.List, 0, 6)
	rlpList = append(rlpList, rlp.WrapInt(a.ChainID.BigInt()))
	rlpList = append(rlpList, rlp.WrapAddress(a.Address))
	rlpList = append(rlpList, rlp.WrapInt(a.Nonce.BigInt()))
	if withSignature {
		yParity, r, s, err := a.signature(ctx)
		if err != nil {
			return nil, err
		}
		rlpList = append(rlpList, rlp.WrapInt(big.NewInt(yParity)))
		rlpList = append(rlpList, rlp.Data(r))
		rlpList = append(rlpList, rlp.Data(s))
	}
	return rlpList, nil
}

// authorizationFromRLP decodes a signed [chain_id, address, nonce, y_parity, r, s] tuple.
// It does not check the signature values, Recover does that.
func authorizationFromRLP(ctx context.Context, e rlp.Element) (*Authorization, error) {
	rlpList, ok := e.(rlp.List)
	if !ok {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "not an RLP list")
	}
	if len(rlpList) != 6 {
		return nil, i18n.NewError(ctx, signermsgs.MsgAuthorizationItemCount, len(rlpList))
	}
	fields := make([]rlp.Data, 6)
	for i := range fields {
		if fields[i], ok = rlpList[i].(rlp.Data); !ok {
			return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "list item is not RLP data")
		}
	}
	address := fields[1].Address()
	if address == nil {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidAuthorization, "address is not 20 bytes")
	}
	return &Authorization{
		ChainID: (*ethtypes.HexInteger)(fields[0].IntOrZero()),
		Address: address,
		Nonce:   (*ethtypes.HexInteger)(fields[2].IntOrZero()),
		YParity: (*ethtypes.HexInteger)(fields[3].IntOrZero()),
		R:       ethtypes.NewHexInteger(new(big.Int).SetBytes(fields[4])),
		S:       ethtypes.NewHexInteger(new(big.Int).SetBytes(fields[5])),
	}, nil
}
