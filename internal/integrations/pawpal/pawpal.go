package pawpal

import (
	"crypto/subtle"
	"fmt"
	"math"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	if expectedKey == "" || len(providedKey) != len(expectedKey) || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}
	payloadRecord, ok := payload.(map[string]any)
	if !ok {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	status, ok := payloadRecord["status"].(string)
	if !ok || status != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	var orderID int64
	switch val := payloadRecord["orderId"].(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 || math.Trunc(val) != val || val > 9_007_199_254_740_991 {
			return WebhookVerification{Outcome: WebhookMalformed}
		}
		orderID = int64(val)
	case int:
		if val <= 0 {
			return WebhookVerification{Outcome: WebhookMalformed}
		}
		orderID = int64(val)
	case int64:
		if val <= 0 || val > 9_007_199_254_740_991 {
			return WebhookVerification{Outcome: WebhookMalformed}
		}
		orderID = val
	default:
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: orderID}
}
