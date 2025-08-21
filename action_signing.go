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
	amount float64,
	toPerp bool,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":   "usdClassTransfer",
		"amount": amount,
		"toPerp": toPerp,
	}
	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetSpotTransferAction signs spot transfer action
func GetSpotTransferAction(
	amount float64,
	destination, token string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":        "spotTransfer",
		"amount":      amount,
		"destination": destination,
		"token":       token,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetUsdTransferAction signs USD transfer action
func GetUsdTransferAction(
	amount float64,
	destination string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":        "usdTransfer",
		"amount":      amount,
		"destination": destination,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetPerpDexClassTransferAction signs perp dex class transfer action
func GetPerpDexClassTransferAction(
	dex, token string,
	amount float64,
	toPerp bool,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":   "perpDexClassTransfer",
		"dex":    dex,
		"token":  token,
		"amount": amount,
		"toPerp": toPerp,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetTokenDelegateAction signs token delegate action
func GetTokenDelegateAction(
	token string,
	amount float64,
	validatorAddress string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":             "tokenDelegate",
		"token":            token,
		"amount":           amount,
		"validatorAddress": validatorAddress,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetWithdrawFromBridgeAction signs withdraw from bridge action
func GetWithdrawFromBridgeAction(
	destination string,
	amount, fee float64,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":        "withdrawFromBridge",
		"destination": destination,
		"amount":      amount,
		"fee":         fee,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetAgent signs agent approval action
func GetAgent(
	agentAddress, agentName string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":         "approveAgent",
		"agentAddress": agentAddress,
		"agentName":    agentName,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetApproveBuilderFee signs approve builder fee action
func GetApproveBuilderFee(
	builderAddress string,
	maxFeeRate float64,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":           "approveBuilderFee",
		"builderAddress": builderAddress,
		"maxFeeRate":     maxFeeRate,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetConvertToMultiSigUserAction signs convert to multi-sig user action
func GetConvertToMultiSigUserAction(
	privateKey *ecdsa.PrivateKey,
	signers []string,
	threshold int,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":      "convertToMultiSigUser",
		"signers":   signers,
		"threshold": threshold,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

// GetMultiSigAction signs multi-signature action
func GetMultiSigAction(
	innerAction map[string]any,
	signers []string,
	signatures []string,
	timestamp int64,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	action := map[string]any{
		"type":       "multiSig",
		"action":     innerAction,
		"signers":    signers,
		"signatures": signatures,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}

func GetOrderAction(
	orders []CreateOrderRequest,
	info *Info,
	builderInfo *BuilderInfo,
	timestamp int64,
	vaultAddress string,
	isMainnet bool,
) (common.Hash, interface{}, error) {
	orderRequests := make([]OrderWire, len(orders))
	for i, order := range orders {
		priceWire, err := floatToWire(order.Price)
		if err != nil {
			return common.Hash{}, nil, fmt.Errorf("failed to wire price for order %d: %w", i, err)
		}

		sizeWire, err := floatToWire(order.Size)
		if err != nil {
			return common.Hash{}, nil, fmt.Errorf("failed to wire size for order %d: %w", i, err)
		}

		// Build order type map with proper field ordering
		orderTypeMap := make(map[string]any)
		if order.OrderType.Limit != nil {
			orderTypeMap["limit"] = map[string]any{
				"tif": order.OrderType.Limit.Tif,
			}
		} else if order.OrderType.Trigger != nil {
			orderTypeMap["trigger"] = map[string]any{
				"triggerPx": order.OrderType.Trigger.TriggerPx,
				"isMarket":  order.OrderType.Trigger.IsMarket,
				"tpsl":      order.OrderType.Trigger.Tpsl,
			}
		}

		orderWire := OrderWire{
			Asset:      info.NameToAsset(order.Coin),
			IsBuy:      order.IsBuy,
			LimitPx:    priceWire,
			Size:       sizeWire,
			ReduceOnly: order.ReduceOnly,
			OrderType:  orderTypeMap,
			Cloid:      order.ClientOrderID,
		}
		orderRequests[i] = orderWire
	}

	action := OrderAction{
		Type:     "order",
		Orders:   orderRequests,
		Grouping: string(GroupingNA),
		Builder:  builderInfo,
	}

	if s, err := GetL1Action(action, "", timestamp, nil, isMainnet); err == nil {
		return s, action, nil
	}

	return common.Hash{}, nil, fmt.Errorf("GetL1Action failed")
}
