package auth

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"client/config"
)

// KeyExchangeRequest определяет структуру JSON запроса
type KeyExchangeRequest struct {
	ID                   string `json:"id"`
	ECDHClientPublicKey  []byte `json:"ecdh_public_key"`
	MLKEMClientPublicKey []byte `json:"ml-kem_public_key"`
	IsRegistring         bool   `json:"is_registring"`
}

// KeyExchangeResponse определяет структуру JSON ответа от сервера
type KeyExchangeResponse struct {
	ECDHServerPublicKey []byte `json:"ecdh_public_key"`
	MLKEMCipherText     []byte `json:"ml-kem_cipher_text"`
}

// KeyExchangeResult представляет результат обмена ключами
type KeyExchangeResult struct {
	SharedSecret []byte
	Error        error
}

func exchangeKeys(deviceInfo string, isRegistring bool) *KeyExchangeResult {
	timeout := 10 * time.Second
	result := make(chan *KeyExchangeResult, 1)

	go func() {
		defer close(result)

		// Генерация пары ключей для кривой P384
		ECDHPrivateKey, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка генерации ключей: %v", err)}
			return
		}

		// Получение открытого ключа в виде байт
		ECDHPublicKeyBytes := ECDHPrivateKey.PublicKey().Bytes()

		MLKEMDK, err := mlkem.GenerateKey1024()
		if err != nil {
			result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка генерации ключей (ML-KEM): %v", err)}
			return
		}

		MLKEMPublicKeyBytes := MLKEMDK.EncapsulationKey().Bytes()

		// Подготовка запроса
		requestBody := KeyExchangeRequest{
			ID:                   deviceInfo,
			ECDHClientPublicKey:  ECDHPublicKeyBytes,
			MLKEMClientPublicKey: MLKEMPublicKeyBytes,
			IsRegistring:         isRegistring,
		}

		requestJSON, err := json.Marshal(requestBody)
		if err != nil {
			result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка маршалинга JSON: %v", err)}
			return
		}

		// Создание контекста с таймаутом
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		// Создание HTTP запроса с контекстом
		req, err := http.NewRequestWithContext(ctx, "POST", config.ForServerReq+config.MainServicePort+"/exchangekey", bytes.NewBuffer(requestJSON))
		if err != nil {
			result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка создания запроса: %v", err)}
			return
		}
		req.Header.Set("Content-Type", "application/json")

		// Выполнение запроса
		client := &http.Client{}
		resp, err := client.Do(req)
		if err != nil {
			// Проверяем, был ли это таймаут
			if ctx.Err() == context.DeadlineExceeded {
				result <- &KeyExchangeResult{Error: fmt.Errorf("Сервер не отвечает")}
			} else {
				result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка отправки запроса: %v", err)}
			}
			return
		}
		defer resp.Body.Close()

		// Чтение ответа от сервера
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка чтения ответа: %v", err)}
			return
		}

		switch resp.StatusCode {
		case http.StatusOK:
			var serverResponse KeyExchangeResponse
			if err := json.Unmarshal(body, &serverResponse); err != nil {
				result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка парсинга ответа: %v", err)}
				return
			}

			// Преобразование байт в ecdh.PublicKey
			ECDHServerPublicKey, err := ecdh.P384().NewPublicKey(serverResponse.ECDHServerPublicKey)
			if err != nil {
				result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка создания публичного ключа сервера (len=%v): %v", len(serverResponse.ECDHServerPublicKey), err)}
				return
			}

			// ВЫЧИСЛЕНИЕ ОБЩЕГО СЕКРЕТА
			ECDHSharedSecret, err := ECDHPrivateKey.ECDH(ECDHServerPublicKey)
			if err != nil {
				result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка вычисления общего секрета (ECDH): %v", err)}
				return
			}

			MLKEMSharedSecret, err := MLKEMDK.Decapsulate(serverResponse.MLKEMCipherText)
			if err != nil {
				result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка вычисления общего секрета (ML-KEM): %v", err)}
				return
			}

			sharedKeys := append(ECDHSharedSecret, MLKEMSharedSecret...)
			key, err := hkdf.Key(sha256.New, sharedKeys, nil, "bubble-crypto-shared-key-mlkem-ecdh", 32)
			if err != nil {
				result <- &KeyExchangeResult{Error: fmt.Errorf("ошибка объединения секретов: %v", err)}
				return
			}

			result <- &KeyExchangeResult{SharedSecret: key}
		case http.StatusBadRequest:
			result <- &KeyExchangeResult{Error: fmt.Errorf("Не удалось обработать запрос")}
		case http.StatusInternalServerError:
			result <- &KeyExchangeResult{Error: fmt.Errorf("Внутреняя ошибка сервера")}
		default:
			result <- &KeyExchangeResult{Error: fmt.Errorf("Ошибка сервера: %s\nТело ответа: %s", resp.Status, string(body))}
		}
	}()

	// Ожидаем результат или таймаут
	select {
	case res := <-result:
		return res
	case <-time.After(timeout):
		return &KeyExchangeResult{Error: fmt.Errorf("Сервер не отвечает")}
	}
}
