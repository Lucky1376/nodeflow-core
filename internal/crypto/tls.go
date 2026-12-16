package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Каталог монтируется как Docker volume, чтобы сохранить сертификат и его отпечаток
// между пересозданиями контейнера. Контроллер определяет новый запуск по instance_id.
const defaultTLSDir = "/etc/agent-tls"

func tlsPaths() (certPath, keyPath string) {
	dir := os.Getenv("AGENT_TLS_DIR")
	if dir == "" {
		dir = defaultTLSDir
	}
	return filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
}

// GenerateOrLoadTLSConfig загружает сертификат с диска или генерирует новый.
func GenerateOrLoadTLSConfig() (*tls.Config, error) {
	certPath, keyPath := tlsPaths()

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err == nil {
		log.Printf("Loaded existing TLS certificate from %s", certPath)
		printCertFingerprint(certPath)
		return baseTLSConfig(cert), nil
	}

	log.Println("No valid certificate found on disk. Generating a new one...")

	// ECDSA P-256 вместо RSA-2048: на 1-vCPU VPS генерация мгновенная вместо ~сотен мс,
	// рукопожатия дешевле, а для пиннинга по SHA-256 отпечатку тип ключа безразличен.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial: %w", err)
	}

	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Nodeflow Core"}},
		NotBefore:             time.Now().Add(-1 * time.Hour), // допуск на расхождение часов
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})

	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return nil, fmt.Errorf("failed to create TLS dir: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return nil, fmt.Errorf("failed to save cert to disk: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to save key to disk: %w", err)
	}

	log.Printf("New TLS certificate generated and saved to %s", certPath)
	printCertFingerprint(certPath)

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to load newly generated key pair: %w", err)
	}
	return baseTLSConfig(tlsCert), nil
}

func baseTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
}

// printCertFingerprint печатает SHA-256 отпечаток DER-сертификата для TLS pinning.
func printCertFingerprint(path string) {
	certPEM, err := os.ReadFile(path)
	if err != nil {
		log.Printf("Could not read certificate for fingerprinting: %v", err)
		return
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		log.Println("Could not decode PEM block for fingerprinting")
		return
	}

	fingerprint := sha256.Sum256(block.Bytes)
	log.Printf("==================================================")
	log.Printf("TLS Certificate SHA-256 Fingerprint:")
	// Человекочитаемая строка для глаз:
	log.Printf("%X", fingerprint)
	// Машинный маркер для надёжного парсинга install/update скриптами.
	// Не полагаемся на "любые 64 hex в логах" — печатаем явный префикс.
	log.Printf("FINGERPRINT=%X", fingerprint)
	log.Printf("==================================================")
}
