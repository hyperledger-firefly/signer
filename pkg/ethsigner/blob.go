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
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/hyperledger-firefly/common/pkg/i18n"
	"github.com/hyperledger-firefly/signer/internal/signermsgs"
	"github.com/hyperledger-firefly/signer/pkg/ethtypes"
	"github.com/hyperledger-firefly/signer/pkg/rlp"
	"github.com/hyperledger-firefly/signer/pkg/secp256k1"
)

const (
	// blobVersionedHashVersionKZG is VERSIONED_HASH_VERSION_KZG, the first byte of a blob versioned hash
	blobVersionedHashVersionKZG byte = 0x01
	// blobSize is 4096 field elements of 32 bytes
	blobSize = 4096 * 32
	// kzgCommitmentSize is the size of a KZG commitment and of a KZG proof, a compressed BLS12-381 G1 point
	kzgCommitmentSize = 48
	// cellProofsPerBlob is CELLS_PER_EXT_BLOB from EIP-7594
	cellProofsPerBlob = 128

	// blobSidecarVersion0 is the EIP-4844 network form, with one blob proof per blob
	blobSidecarVersion0 byte = 0
	// blobSidecarVersion1 is the EIP-7594 network form, with 128 cell proofs per blob
	blobSidecarVersion1 byte = 1
)

// BlobSidecar is the blob data sent alongside an EIP-4844 (type 3) transaction in its network form.
type BlobSidecar struct {
	Blobs       []ethtypes.HexBytes0xPrefix `ffstruct:"EthBlobSidecar" json:"blobs"`
	Commitments []ethtypes.HexBytes0xPrefix `ffstruct:"EthBlobSidecar" json:"commitments"`
	Proofs      []ethtypes.HexBytes0xPrefix `ffstruct:"EthBlobSidecar" json:"proofs"`
}

// KZGCommitmentToVersionedHash returns the blob versioned hash of a KZG commitment:
// 0x01 || sha256(commitment)[1:]
func KZGCommitmentToVersionedHash(commitment []byte) ethtypes.HexBytes0xPrefix {
	hash := sha256.Sum256(commitment)
	hash[0] = blobVersionedHashVersionKZG
	return hash[:]
}

// isBlobVersionedHash checks for 32 bytes that start with the KZG version byte
func isBlobVersionedHash(hash []byte) bool {
	return len(hash) == 32 && hash[0] == blobVersionedHashVersionKZG
}

// validate checks the sidecar against the blob versioned hashes of a transaction, and
// returns the version of the network form.
func (s *BlobSidecar) validate(ctx context.Context, hashes []ethtypes.HexBytes0xPrefix) (byte, error) {
	if s == nil {
		return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "sidecar missing")
	}
	n := len(hashes)
	if n == 0 || len(s.Blobs) != n || len(s.Commitments) != n {
		return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar,
			fmt.Sprintf("%d blobs and %d commitments for %d blob versioned hashes", len(s.Blobs), len(s.Commitments), n))
	}
	var version byte
	switch len(s.Proofs) {
	case n:
		version = blobSidecarVersion0
	case n * cellProofsPerBlob:
		version = blobSidecarVersion1
	default:
		return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar,
			fmt.Sprintf("%d proofs for %d blobs, expected %d blob proofs or %d cell proofs", len(s.Proofs), n, n, n*cellProofsPerBlob))
	}
	for i := range hashes {
		if len(s.Blobs[i]) != blobSize {
			return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, fmt.Sprintf("blob %d is not %d bytes", i, blobSize))
		}
		if len(s.Commitments[i]) != kzgCommitmentSize {
			return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, fmt.Sprintf("commitment %d is not %d bytes", i, kzgCommitmentSize))
		}
		if !bytes.Equal(hashes[i], KZGCommitmentToVersionedHash(s.Commitments[i])) {
			return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, fmt.Sprintf("commitment %d does not match its blob versioned hash", i))
		}
	}
	for i, proof := range s.Proofs {
		if len(proof) != kzgCommitmentSize {
			return 0, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, fmt.Sprintf("proof %d is not %d bytes", i, kzgCommitmentSize))
		}
	}
	return version, nil
}

// blobSidecarFromRLP splits the RLP list of the network form of a type 3 transaction:
// version 0 is [tx_payload_body, blobs, commitments, proofs]
// version 1 is [tx_payload_body, wrapper_version, blobs, commitments, cell_proofs]
func blobSidecarFromRLP(ctx context.Context, wrapper rlp.List) (rlp.List, *BlobSidecar, error) {
	// Version 0 has no version item, so its second item is the list of blobs
	sidecarRLP := wrapper[1:]
	version := blobSidecarVersion0
	if len(sidecarRLP) > 0 && !sidecarRLP[0].IsList() {
		if !bytes.Equal(sidecarRLP[0].ToData(), []byte{blobSidecarVersion1}) {
			return nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "unsupported wrapper version")
		}
		sidecarRLP = sidecarRLP[1:]
		version = blobSidecarVersion1
	}
	if len(sidecarRLP) != 3 {
		return nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "expected blobs, commitments and proofs")
	}
	var fields [3][]ethtypes.HexBytes0xPrefix
	for i, e := range sidecarRLP {
		itemList, ok := e.(rlp.List)
		if !ok {
			return nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "blobs, commitments or proofs is not an RLP list")
		}
		fields[i] = make([]ethtypes.HexBytes0xPrefix, len(itemList))
		for j, item := range itemList {
			data, ok := item.(rlp.Data)
			if !ok {
				return nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "list item is not RLP data")
			}
			fields[i][j] = ethtypes.HexBytes0xPrefix(data)
		}
	}
	sidecar := &BlobSidecar{Blobs: fields[0], Commitments: fields[1], Proofs: fields[2]}
	// The version item must agree with the number of proofs, which is what validate goes by
	if (len(sidecar.Proofs) == len(sidecar.Blobs)) != (version == blobSidecarVersion0) {
		return nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar,
			fmt.Sprintf("%d proofs for %d blobs does not match wrapper version %d", len(sidecar.Proofs), len(sidecar.Blobs), version))
	}
	return wrapper[0].(rlp.List), sidecar, nil
}

// EncodeEIP4844NetworkTransaction wraps a signed raw EIP-4844 (type 3) transaction with its
// blob sidecar, to give the network form that eth_sendRawTransaction needs:
// 0x03 || rlp([tx_payload_body, blobs, commitments, proofs]) with one proof per blob (EIP-4844)
// 0x03 || rlp([tx_payload_body, 1, blobs, commitments, cell_proofs]) with 128 cell proofs per blob (EIP-7594)
// The KZG proofs are not verified, as it's done by the node.
func EncodeEIP4844NetworkTransaction(ctx context.Context, signedTx ethtypes.HexBytes0xPrefix, chainID int64, sidecar *BlobSidecar) ([]byte, error) {
	rlpList, tx, existing, err := decodeEIP4844SignaturePayload(ctx, signedTx, chainID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "transaction is already in network form")
	}
	// The wrapped transaction goes to the node as it is, so it must be exactly the 14 items with a valid signature shape
	if len(rlpList) != 14 {
		return nil, i18n.NewError(ctx, signermsgs.MsgInvalidEIP4844Transaction, fmt.Sprintf("expected 14 RLP items, found %d", len(rlpList)))
	}
	if _, _, _, err := eip4844Signature(ctx, rlpList); err != nil {
		return nil, err
	}
	version, err := sidecar.validate(ctx, tx.BlobVersionedHashes)
	if err != nil {
		return nil, err
	}
	wrapper := rlp.List{rlpList}
	if version == blobSidecarVersion1 {
		wrapper = append(wrapper, rlp.Data{blobSidecarVersion1})
	}
	for _, field := range [][]ethtypes.HexBytes0xPrefix{sidecar.Blobs, sidecar.Commitments, sidecar.Proofs} {
		itemList := make(rlp.List, len(field))
		for i, item := range field {
			itemList[i] = rlp.Data(item)
		}
		wrapper = append(wrapper, itemList)
	}
	return append([]byte{TransactionType4844}, wrapper.Encode()...), nil
}

// DecodeEIP4844NetworkTransaction splits the network form of an EIP-4844 (type 3) transaction
// into the signed raw transaction and its blob sidecar, version 0 or version 1.
func DecodeEIP4844NetworkTransaction(ctx context.Context, rawTx ethtypes.HexBytes0xPrefix, chainID int64) ([]byte, *BlobSidecar, error) {
	rlpList, _, sidecar, err := decodeEIP4844SignaturePayload(ctx, rawTx, chainID)
	if err != nil {
		return nil, nil, err
	}
	if sidecar == nil {
		return nil, nil, i18n.NewError(ctx, signermsgs.MsgInvalidBlobSidecar, "transaction is not in network form")
	}
	return append([]byte{TransactionType4844}, rlpList.Encode()...), sidecar, nil
}

// SignEIP4844WithSidecar signs an EIP-4844 (type 3) transaction, and returns it in the
// network form with the blob sidecar. See EncodeEIP4844NetworkTransaction.
func (t *Transaction) SignEIP4844WithSidecar(signer secp256k1.Signer, chainID int64, sidecar *BlobSidecar) ([]byte, error) {
	// Check the sidecar first, so a bad one does not cost a signature
	ctx := context.Background()
	if _, err := sidecar.validate(ctx, t.BlobVersionedHashes); err != nil {
		return nil, err
	}
	signedTx, err := t.SignEIP4844(signer, chainID)
	if err != nil {
		return nil, err
	}
	return EncodeEIP4844NetworkTransaction(ctx, signedTx, chainID, sidecar)
}
