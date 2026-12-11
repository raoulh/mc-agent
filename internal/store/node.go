// Package store encodes the SSH keys kept in the Moolticute data node and
// converts them to and from agent key blobs.
package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/gob"
	"fmt"
)

// Service is the Moolticute data node holding the keys.
const Service = "Moolticute SSH Keys"

// MaxNodeSize is the largest gob payload Moolticute accepts for the SSH node
// (MP_MAX_SSH_SIZE, checked on the decoded node_data).
const MaxNodeSize = 50 * 1024

// maxNodeDataLen leaves room for nodes written by other tools that are
// somewhat larger than what Moolticute accepts today.
const maxNodeDataLen = 4 * MaxNodeSize

// McBinKeys is the gob payload of the node: one agent ADD_IDENTITY blob per key.
// gob writes the type name on the wire, so the name must not change.
type McBinKeys [][]byte

// DecodeNode decodes a node_data string into its key blobs.
func DecodeNode(nodeData string) ([][]byte, error) {
	// The node comes from the device: bound it before base64 and gob allocate for it.
	if len(nodeData) > maxNodeDataLen {
		return nil, fmt.Errorf("node data of %d bytes, maximum is %d", len(nodeData), maxNodeDataLen)
	}
	raw, err := base64.StdEncoding.DecodeString(nodeData)
	if err != nil {
		return nil, fmt.Errorf("decode node base64: %w", err)
	}
	var keys McBinKeys
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&keys); err != nil {
		return nil, fmt.Errorf("decode node gob: %w", err)
	}
	return keys, nil
}

// EncodeNode encodes key blobs into a node_data string. It fails when the
// payload would not fit in the device.
func EncodeNode(blobs [][]byte) (string, error) {
	keys := McBinKeys(blobs)
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&keys); err != nil {
		return "", fmt.Errorf("encode node gob: %w", err)
	}
	if buf.Len() > MaxNodeSize {
		return "", fmt.Errorf("keys too large for the device: %d keys take %d bytes, maximum is %d "+
			"(a post-quantum key takes about 1.5 KiB); remove keys first", len(blobs), buf.Len(), MaxNodeSize)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// Node is the device side of the store.
type Node interface {
	// GetDataNode reports found=false when the node does not exist.
	GetDataNode(ctx context.Context, service string) (nodeData string, found bool, err error)
	SetDataNode(ctx context.Context, service, nodeData string) error
}

// Load reads and parses every entry of the device node, in device order.
// A missing node holds no keys.
func Load(ctx context.Context, n Node) ([]Entry, error) {
	nodeData, found, err := n.GetDataNode(ctx, Service)
	if err != nil || !found {
		return nil, err
	}
	blobs, err := DecodeNode(nodeData)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(blobs))
	for i, b := range blobs {
		entries[i] = ParseEntry(b)
	}
	return entries, nil
}

// Save writes the entries to the device, each one as its raw blob.
func Save(ctx context.Context, n Node, entries []Entry) error {
	var blobs [][]byte
	for _, e := range entries {
		blobs = append(blobs, e.Raw)
	}
	nodeData, err := EncodeNode(blobs)
	if err != nil {
		return err
	}
	return n.SetDataNode(ctx, Service, nodeData)
}
