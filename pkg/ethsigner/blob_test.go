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
	"fmt"
	"math/big"
	"testing"

	"github.com/hyperledger-firefly/signer/mocks/secp256k1mocks"
	"github.com/hyperledger-firefly/signer/pkg/ethtypes"
	"github.com/hyperledger-firefly/signer/pkg/rlp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Vectors generated with go-ethereum v1.17.6 for the two blobs of test4844RawTx.
// Blob 0 is all zeros. Blob 1 has every field element set to testBlobFieldElement.
// The commitments are from kzg4844.BlobToCommitment. A constant blob is a constant polynomial,
// so kzg4844.ComputeBlobProof and all 128 kzg4844.ComputeCellProofs give the point at infinity.
// The network hashes are keccak256 of Transaction.MarshalBinary after WithBlobTxSidecar,
// with a types.BlobSidecarVersion0 and a types.BlobSidecarVersion1 sidecar.
const (
	testBlobFieldElement  = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	testBlobCommitment0   = "0xc00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	testBlobCommitment1   = "0x95fde78acd5f6886ddaf5d0056610167c513d09c1c0efabbc7cdcc69beea113779c4a81e2d24daafc5387dbf6ac5fe48"
	testKZGInfinity       = testBlobCommitment0
	test4844NetworkV0Len  = 262552
	test4844NetworkV0Hash = "0xc6870bc746adc1b51e922b8fb59ebe39b080ce125e3af285b009d4d8f1a4cebb"
	test4844NetworkV1Len  = 275000
	test4844NetworkV1Hash = "0xb16338610bf743a221bc548463ec0eb9a79df5854b3ac6dd524f2f6099ca7eab"
)

// newTestBlobSidecar returns the sidecar of test4844RawTx, with blob proofs (version 0)
// or cell proofs (version 1)
func newTestBlobSidecar(version byte) *BlobSidecar {
	sidecar := &BlobSidecar{
		Blobs: []ethtypes.HexBytes0xPrefix{
			make([]byte, blobSize),
			bytes.Repeat(ethtypes.MustNewHexBytes0xPrefix(testBlobFieldElement), 4096),
		},
		Commitments: []ethtypes.HexBytes0xPrefix{
			ethtypes.MustNewHexBytes0xPrefix(testBlobCommitment0),
			ethtypes.MustNewHexBytes0xPrefix(testBlobCommitment1),
		},
	}
	proofCount := len(sidecar.Blobs)
	if version == blobSidecarVersion1 {
		proofCount *= cellProofsPerBlob
	}
	for i := 0; i < proofCount; i++ {
		sidecar.Proofs = append(sidecar.Proofs, ethtypes.MustNewHexBytes0xPrefix(testKZGInfinity))
	}
	return sidecar
}

// newTest4844NetworkRLP returns the RLP items of the network form of the type-3 vector, for tests to change
func newTest4844NetworkRLP(t *testing.T, version byte) rlp.List {
	networkTx, err := EncodeEIP4844NetworkTransaction(context.Background(), ethtypes.MustNewHexBytes0xPrefix(test4844RawTx), 1337, newTestBlobSidecar(version))
	require.NoError(t, err)
	decoded, _, err := rlp.Decode(networkTx[1:])
	require.NoError(t, err)
	return decoded.(rlp.List)
}

func TestKZGCommitmentToVersionedHash(t *testing.T) {
	assert.Equal(t, test4844BlobHash0, KZGCommitmentToVersionedHash(ethtypes.MustNewHexBytes0xPrefix(testBlobCommitment0)).String())
	assert.Equal(t, test4844BlobHash1, KZGCommitmentToVersionedHash(ethtypes.MustNewHexBytes0xPrefix(testBlobCommitment1)).String())
}

func TestEIP4844NetworkVector(t *testing.T) {
	ctx := context.Background()
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test4844RawTx)
	for _, tc := range []struct {
		name    string
		version byte
		len     int
		prefix  string
		hash    string
	}{
		{"version 0", blobSidecarVersion0, test4844NetworkV0Len, "0x03fa040193f8bd8205390784", test4844NetworkV0Hash},
		{"version 1", blobSidecarVersion1, test4844NetworkV1Len, "0x03fa043233f8bd8205390784", test4844NetworkV1Hash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sidecar := newTestBlobSidecar(tc.version)

			networkTx, err := EncodeEIP4844NetworkTransaction(ctx, rawTx, 1337, sidecar)
			require.NoError(t, err)
			assert.Len(t, networkTx, tc.len)
			assert.Equal(t, tc.prefix, ethtypes.HexBytes0xPrefix(networkTx[0:12]).String())
			assert.Equal(t, tc.hash, keccak(networkTx))

			signedAndWrapped, err := newTest4844Transaction().SignEIP4844WithSidecar(newTest7702Sponsor(t), 1337, sidecar)
			require.NoError(t, err)
			assert.True(t, bytes.Equal(networkTx, signedAndWrapped))

			// The network form splits back into the signed transaction and the same sidecar
			signedTx, decodedSidecar, err := DecodeEIP4844NetworkTransaction(ctx, networkTx, 1337)
			require.NoError(t, err)
			assert.Equal(t, test4844RawTx, ethtypes.HexBytes0xPrefix(signedTx).String())
			assert.True(t, assert.ObjectsAreEqual(sidecar, decodedSidecar))

			// Recover takes the network form, and gives the same result as for the signed transaction
			signer, tx, err := RecoverRawTransaction(ctx, networkTx, 1337)
			require.NoError(t, err)
			assertTest4844Recovered(t, signer, tx)
		})
	}
}

func TestBlobSidecarInvalid(t *testing.T) {
	short := func(b ethtypes.HexBytes0xPrefix) ethtypes.HexBytes0xPrefix { return b[0 : len(b)-1] }
	for _, tc := range []struct {
		name    string
		version byte
		mutate  func(sidecar *BlobSidecar) *BlobSidecar
		errMsg  string
	}{
		{"nil sidecar", 0, func(*BlobSidecar) *BlobSidecar { return nil }, "FF22104.*missing"},
		{"empty sidecar", 0, func(*BlobSidecar) *BlobSidecar { return &BlobSidecar{} }, "FF22104.*0 blobs and 0 commitments for 2"},
		{"one blob for two hashes", 0, func(s *BlobSidecar) *BlobSidecar { s.Blobs = s.Blobs[0:1]; return s }, "FF22104.*1 blobs and 2 commitments for 2"},
		{"three commitments for two hashes", 0, func(s *BlobSidecar) *BlobSidecar {
			s.Commitments = append(s.Commitments, s.Commitments[0])
			return s
		}, "FF22104.*2 blobs and 3 commitments for 2"},
		{"no proofs", 0, func(s *BlobSidecar) *BlobSidecar { s.Proofs = nil; return s }, "FF22104.*0 proofs for 2 blobs"},
		{"three blob proofs", 0, func(s *BlobSidecar) *BlobSidecar { s.Proofs = append(s.Proofs, s.Proofs[0]); return s }, "FF22104.*3 proofs for 2 blobs"},
		{"255 cell proofs", 1, func(s *BlobSidecar) *BlobSidecar { s.Proofs = s.Proofs[1:]; return s }, "FF22104.*255 proofs for 2 blobs, expected 2 blob proofs or 256 cell proofs"},
		{"short blob", 0, func(s *BlobSidecar) *BlobSidecar { s.Blobs[1] = short(s.Blobs[1]); return s }, "FF22104.*blob 1 is not 131072 bytes"},
		{"long blob", 0, func(s *BlobSidecar) *BlobSidecar { s.Blobs[0] = append(s.Blobs[0], 0x00); return s }, "FF22104.*blob 0 is not 131072 bytes"},
		{"short commitment", 0, func(s *BlobSidecar) *BlobSidecar { s.Commitments[1] = short(s.Commitments[1]); return s }, "FF22104.*commitment 1 is not 48 bytes"},
		{"commitments in the wrong order", 0, func(s *BlobSidecar) *BlobSidecar {
			s.Commitments[0], s.Commitments[1] = s.Commitments[1], s.Commitments[0]
			return s
		}, "FF22104.*commitment 0 does not match"},
		{"short blob proof", 0, func(s *BlobSidecar) *BlobSidecar { s.Proofs[1] = short(s.Proofs[1]); return s }, "FF22104.*proof 1 is not 48 bytes"},
		{"short cell proof", 1, func(s *BlobSidecar) *BlobSidecar { s.Proofs[255] = short(s.Proofs[255]); return s }, "FF22104.*proof 255 is not 48 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sidecar := tc.mutate(newTestBlobSidecar(tc.version))

			_, err := EncodeEIP4844NetworkTransaction(context.Background(), ethtypes.MustNewHexBytes0xPrefix(test4844RawTx), 1337, sidecar)
			assert.Regexp(t, tc.errMsg, err)

			// The signer is not called for a bad sidecar
			_, err = newTest4844Transaction().SignEIP4844WithSidecar(&secp256k1mocks.Signer{}, 1337, sidecar)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}

func TestEIP4844NetworkErrors(t *testing.T) {
	ctx := context.Background()
	rawTx := ethtypes.MustNewHexBytes0xPrefix(test4844RawTx)
	sidecar := newTestBlobSidecar(blobSidecarVersion0)
	networkTx, err := EncodeEIP4844NetworkTransaction(ctx, rawTx, 1337, sidecar)
	require.NoError(t, err)

	_, err = EncodeEIP4844NetworkTransaction(ctx, networkTx, 1337, sidecar)
	assert.Regexp(t, "FF22104.*already in network form", err)

	_, err = EncodeEIP4844NetworkTransaction(ctx, rawTx, 1, sidecar)
	assert.Regexp(t, "FF22086", err)

	// The node would reject these, so they must not be wrapped
	extraItem := append(decodeTest4844RLP(t), rlp.Data{0x01})
	_, err = EncodeEIP4844NetworkTransaction(ctx, append([]byte{TransactionType4844}, extraItem.Encode()...), 1337, sidecar)
	assert.Regexp(t, "FF22100.*expected 14 RLP items, found 15", err)
	badYParity := decodeTest4844RLP(t)
	badYParity[11] = rlp.WrapInt(big.NewInt(28))
	_, err = EncodeEIP4844NetworkTransaction(ctx, append([]byte{TransactionType4844}, badYParity.Encode()...), 1337, sidecar)
	assert.Regexp(t, "FF22100.*signature is invalid", err)

	_, _, err = DecodeEIP4844NetworkTransaction(ctx, rawTx, 1337)
	assert.Regexp(t, "FF22104.*not in network form", err)

	_, _, err = DecodeEIP4844NetworkTransaction(ctx, networkTx, 1)
	assert.Regexp(t, "FF22086", err)

	// With no blob hashes there is nothing to check the sidecar against
	txn := newTest4844Transaction()
	txn.BlobVersionedHashes = nil
	_, err = txn.SignEIP4844WithSidecar(newTest7702Sponsor(t), 1337, sidecar)
	assert.Regexp(t, "FF22104.*for 0 blob versioned hashes", err)

	msn := &secp256k1mocks.Signer{}
	msn.On("Sign", mock.Anything).Return(nil, fmt.Errorf("pop"))
	_, err = newTest4844Transaction().SignEIP4844WithSidecar(msn, 1337, sidecar)
	assert.Regexp(t, "pop", err)
}

func TestRecoverEIP4844NetworkMalformed(t *testing.T) {
	set := func(i int, mutate func(e rlp.Element) rlp.Element) func(rlp.List) rlp.List {
		return func(wrapper rlp.List) rlp.List {
			wrapper[i] = mutate(wrapper[i])
			return wrapper
		}
	}
	value := func(e rlp.Element) func(rlp.Element) rlp.Element {
		return func(rlp.Element) rlp.Element { return e }
	}
	for _, tc := range []struct {
		name    string
		version byte
		mutate  func(wrapper rlp.List) rlp.List
		errMsg  string
	}{
		{"only the transaction", 0, func(wrapper rlp.List) rlp.List { return wrapper[0:1] }, "FF22100.*FF22104.*expected blobs, commitments and proofs"},
		{"version 0 with no proofs item", 0, func(wrapper rlp.List) rlp.List { return wrapper[0:3] }, "FF22100.*FF22104.*expected blobs, commitments and proofs"},
		{"version 0 with an extra item", 0, func(wrapper rlp.List) rlp.List { return append(wrapper, rlp.List{}) }, "FF22100.*FF22104.*expected blobs, commitments and proofs"},
		{"version 1 with no proofs item", 1, func(wrapper rlp.List) rlp.List { return wrapper[0:4] }, "FF22100.*FF22104.*expected blobs, commitments and proofs"},
		{"version 2", 1, set(1, value(rlp.Data{0x02})), "FF22100.*FF22104.*unsupported wrapper version"},
		{"version 0 as an explicit item", 1, set(1, value(rlp.Data{})), "FF22100.*FF22104.*unsupported wrapper version"},
		{"version 1 with blob proofs", 0, func(wrapper rlp.List) rlp.List {
			return append(rlp.List{wrapper[0], rlp.Data{0x01}}, wrapper[1:]...)
		}, "FF22100.*FF22104.*2 proofs for 2 blobs does not match wrapper version 1"},
		{"version 0 with cell proofs", 1, func(wrapper rlp.List) rlp.List {
			return append(rlp.List{wrapper[0]}, wrapper[2:]...)
		}, "FF22100.*FF22104.*256 proofs for 2 blobs does not match wrapper version 0"},
		{"commitments is data", 0, set(2, value(rlp.Data{0x01})), "FF22100.*FF22104.*not an RLP list"},
		{"proof is a list", 1, set(4, func(e rlp.Element) rlp.Element {
			e.(rlp.List)[7] = rlp.List{}
			return e
		}), "FF22100.*FF22104.*list item is not RLP data"},
		// The sidecar is checked against the transaction, TestBlobSidecarInvalid has the rest of those cases
		{"commitment for another blob", 0, set(2, func(e rlp.Element) rlp.Element {
			return rlp.List{e.(rlp.List)[0], e.(rlp.List)[0]}
		}), "FF22100.*FF22104.*commitment 1 does not match"},
		// The wrapped transaction gets the same checks as the signed transaction
		{"transaction with no signature", 0, set(0, func(e rlp.Element) rlp.Element { return e.(rlp.List)[0:11] }), "FF22100.*EOF"},
		{"transaction in a second wrapper", 0, set(0, func(e rlp.Element) rlp.Element {
			return append(rlp.List{e}, e.(rlp.List)[1:]...)
		}), "FF22086"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawTx := append([]byte{TransactionType4844}, tc.mutate(newTest4844NetworkRLP(t, tc.version)).Encode()...)

			_, _, err := RecoverEIP4844Transaction(context.Background(), rawTx, 1337)
			assert.Regexp(t, tc.errMsg, err)
		})
	}
}
