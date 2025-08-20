package hyperliquid

import (
	"crypto/ecdsa"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

// getInner implements the same logic as Python's sign_inner
func getInner(
	typedData apitypes.TypedData,
) (common.Hash, error) {
	// Create EIP-712 hash
	domainSeparator, err := typedData.HashStruct("EIP712Domain", typedData.Domain.Map())
	if err != nil {
		return common.Hash{}, fmt.Errorf("failed to hash domain: %w", err)
	}

	typedDataHash, err := typedData.HashStruct(typedData.PrimaryType, typedData.Message)
	if err != nil {
		return common.Hash{}, fmt.Errorf("failed to hash typed data: %w", err)
	}

	rawData := []byte{0x19, 0x01}
	rawData = append(rawData, domainSeparator...)
	rawData = append(rawData, typedDataHash...)
	msgHash := crypto.Keccak256Hash(rawData)

	return msgHash, nil
}

// GetL1Action implements the same logic as Python's sign_l1_action
func GetL1Action(
	privateKey *ecdsa.PrivateKey,
	action any,
	vaultAddress string,
	timestamp int64,
	expiresAfter *int64,
	isMainnet bool,
) (common.Hash, error) {
	// Step 1: Create action hash
	hash := actionHash(action, vaultAddress, timestamp, expiresAfter)

	// Step 2: Construct phantom agent
	phantomAgent := constructPhantomAgent(hash, isMainnet)

	// Step 3: Create l1 payload
	typedData := l1Payload(phantomAgent)

	// Step 4: Sign using EIP-712
	return getInner(typedData)
}

// GetUsdClassTransferAction signs USD class transfer action
func GetUsdClassTransferAction(
	privateKey *ecdsa.PrivateKey,
	amount float64,
	toPerp bool,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":   "usdClassTransfer",
		"amount": amount,
		"toPerp": toPerp,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetSpotTransferAction signs spot transfer action
func GetSpotTransferAction(
	privateKey *ecdsa.PrivateKey,
	amount float64,
	destination, token string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":        "spotTransfer",
		"amount":      amount,
		"destination": destination,
		"token":       token,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetUsdTransferAction signs USD transfer action
func GetUsdTransferAction(
	privateKey *ecdsa.PrivateKey,
	amount float64,
	destination string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":        "usdTransfer",
		"amount":      amount,
		"destination": destination,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetPerpDexClassTransferAction signs perp dex class transfer action
func GetPerpDexClassTransferAction(
	privateKey *ecdsa.PrivateKey,
	dex, token string,
	amount float64,
	toPerp bool,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":   "perpDexClassTransfer",
		"dex":    dex,
		"token":  token,
		"amount": amount,
		"toPerp": toPerp,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetTokenDelegateAction signs token delegate action
func GetTokenDelegateAction(
	privateKey *ecdsa.PrivateKey,
	token string,
	amount float64,
	validatorAddress string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":             "tokenDelegate",
		"token":            token,
		"amount":           amount,
		"validatorAddress": validatorAddress,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetWithdrawFromBridgeAction signs withdraw from bridge action
func GetWithdrawFromBridgeAction(
	privateKey *ecdsa.PrivateKey,
	destination string,
	amount, fee float64,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":        "withdrawFromBridge",
		"destination": destination,
		"amount":      amount,
		"fee":         fee,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetAgent signs agent approval action
func GetAgent(
	privateKey *ecdsa.PrivateKey,
	agentAddress, agentName string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":         "approveAgent",
		"agentAddress": agentAddress,
		"agentName":    agentName,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetApproveBuilderFee signs approve builder fee action
func GetApproveBuilderFee(
	privateKey *ecdsa.PrivateKey,
	builderAddress string,
	maxFeeRate float64,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":           "approveBuilderFee",
		"builderAddress": builderAddress,
		"maxFeeRate":     maxFeeRate,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetConvertToMultiSigUserAction signs convert to multi-sig user action
func GetConvertToMultiSigUserAction(
	privateKey *ecdsa.PrivateKey,
	signers []string,
	threshold int,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":      "convertToMultiSigUser",
		"signers":   signers,
		"threshold": threshold,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}

// GetMultiSigAction signs multi-signature action
func GetMultiSigAction(
	privateKey *ecdsa.PrivateKey,
	innerAction map[string]any,
	signers []string,
	signatures []string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, error) {
	action := map[string]any{
		"type":       "multiSig",
		"action":     innerAction,
		"signers":    signers,
		"signatures": signatures,
	}

	return GetL1Action(privateKey, action, "", timestamp, nil, isMainnet)
}
