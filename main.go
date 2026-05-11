package main

import (
    "crypto"
    "crypto/rand"
    "crypto/rsa"
    "crypto/x509"
    "crypto/x509/pkix"
    "encoding/pem"
    "fmt"
    "math/big"
    "net"
    "net/http"
    "os"
    "time"
)

func main() {
    keyPEM, err := os.ReadFile("key.pem")
    if err != nil {
        panic(fmt.Errorf("failed to read key.pem: %w", err))
    }

    privateKey, err := parsePrivateKey(keyPEM)
    if err != nil {
        panic(fmt.Errorf("failed to parse private key: %w", err))
    }

    http.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
        certPEM, err := generateSelfSignedCert(privateKey)
        if err != nil {
            http.Error(w, "failed to generate certificate", http.StatusInternalServerError)
            return
        }

        w.Header().Set("Content-Type", "application/x-pem-file")
        _, _ = w.Write(certPEM)
    })

    http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        _, _ = w.Write([]byte("self-signed cert server running on localhost:8001\n"))
    })

    fmt.Println("listening on http://localhost:8001")
    if err := http.ListenAndServe("localhost:8001", nil); err != nil {
        panic(err)
    }
}

func parsePrivateKey(pemBytes []byte) (crypto.PrivateKey, error) {
    block, _ := pem.Decode(pemBytes)
    if block == nil {
        return nil, fmt.Errorf("invalid PEM data")
    }

    switch block.Type {
    case "RSA PRIVATE KEY":
        return x509.ParsePKCS1PrivateKey(block.Bytes)
    case "PRIVATE KEY":
        return x509.ParsePKCS8PrivateKey(block.Bytes)
    default:
        return nil, fmt.Errorf("unsupported private key type: %s", block.Type)
    }
}

func generateSelfSignedCert(key crypto.PrivateKey) ([]byte, error) {
    template := x509.Certificate{
        SerialNumber: big.NewInt(time.Now().UnixNano()),
        Subject: pkix.Name{
            CommonName:   "localhost",
            Organization: []string{"test-project-1"},
        },
        NotBefore:             time.Now().Add(-5 * time.Minute),
        NotAfter:              time.Now().Add(365 * 24 * time.Hour),
        KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
        ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
        BasicConstraintsValid: true,
        DNSNames:              []string{"localhost"},
        IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
    }

    var publicKey crypto.PublicKey
    switch k := key.(type) {
    case *rsa.PrivateKey:
        publicKey = &k.PublicKey
    default:
        return nil, fmt.Errorf("unsupported private key type for certificate generation")
    }

    derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, publicKey, key)
    if err != nil {
        return nil, err
    }

    pemBlock := &pem.Block{
        Type:  "CERTIFICATE",
        Bytes: derBytes,
    }
    return pem.EncodeToMemory(pemBlock), nil
}
