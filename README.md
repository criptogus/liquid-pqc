# Liquid PQC

**Seu site e seu código estão prontos para o computador quântico?** Descubra em 1 minuto, de graça.

*[English below](#english)*

Liquid PQC é um scanner open source de prontidão pós-quântica. Ele testa se o seu site já usa troca de chaves pós-quântica e varre o seu código atrás de criptografia que um computador quântico vai quebrar (RSA, ECDSA, ECDH, Diffie-Hellman). No fim, você recebe uma nota de A a F e o que trocar.

```bash
pip install git+https://github.com/criptogus/liquid-pqc
liquid-pqc --site suaempresa.com.br --path .
```

## Por que isso importa agora

- **Colete agora, decifre depois.** Dados capturados hoje (contratos, saúde, financeiro) podem ser abertos quando o computador quântico chegar.
- **Os padrões já existem.** O NIST publicou ML-KEM (FIPS 203), ML-DSA (FIPS 204) e SLH-DSA (FIPS 205) em 2024.
- **Grandes clientes vão cobrar.** Prontidão pós-quântica está entrando nas auditorias de fornecedores.

## O que ele verifica

| Verificação | Como |
| --- | --- |
| Troca de chaves pós-quântica no site | Faz um handshake TLS 1.3 real oferecendo só `X25519MLKEM768` / `SecP256r1MLKEM768` e vê se o servidor aceita |
| Versão de TLS e certificado | Algoritmo e tamanho da chave do certificado |
| Código | RSA, ECDH/DH, ECDSA, JWT RS256/ES256, MD5/SHA-1, AES-128 e chaves privadas no repositório (Python, JS/TS, Java, Go, Ruby, PHP, C#, configs) |
| Inventário criptográfico | `--cbom arquivo.json` gera um CBOM no padrão CycloneDX 1.6 |

Nada sai da sua máquina: o scan de código é 100% local.

## Uso

```bash
liquid-pqc --site suaempresa.com.br          # só o site
liquid-pqc --path ./meu-projeto              # só o código
liquid-pqc --path . --json                   # saída para automação
liquid-pqc --path . --cbom cbom.json         # inventário criptográfico
liquid-pqc --path . --fail-under 60          # quebra o CI se a nota for baixa
```

### No GitHub Actions

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install git+https://github.com/criptogus/liquid-pqc
- run: liquid-pqc --path . --fail-under 60
```

## Como migrar (resumo)

1. **Tráfego (TLS):** ative `X25519MLKEM768`. Cloudflare e outras CDNs já fazem; em servidor próprio use OpenSSL 3.5+.
2. **Troca de chaves no app:** modo híbrido X25519 + ML-KEM-768 com [liboqs](https://github.com/open-quantum-safe/liboqs) ou Bouncy Castle.
3. **Assinaturas:** planeje ML-DSA, começando pelas de longa duração (contratos, firmware, documentos).
4. **Simétrico e hash:** AES-256 e SHA-256+ já são considerados seguros.

Não criamos algoritmos próprios: recomendamos só padrões do NIST e bibliotecas auditadas.

## Selo e monitoramento

O scanner é e continuará gratuito. Para um **selo público "Quantum Ready"**, report completo com plano de migração priorizado e monitoramento mensal, use a [Liquid Cybersecurity](https://liquidplatform.org/quantum?utm_source=github&utm_medium=readme).

## Limitações

- O scan de código usa padrões de texto: pode haver falsos positivos e não cobre todas as bibliotecas.
- Certificados ML-DSA ainda não são aceitos pelos navegadores; por isso certificado clássico é aviso leve, não falha.

Contribuições são bem-vindas. Licença Apache 2.0.

---

## English

Liquid PQC is an open source post-quantum readiness scanner. It checks whether your website negotiates hybrid post-quantum key exchange (ML-KEM) and scans your source code for quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH), then gives an A–F grade, migration guidance and an optional CycloneDX CBOM.

```bash
pip install git+https://github.com/criptogus/liquid-pqc
liquid-pqc --site example.com --path .
```

Built by [Liquid Cybersecurity](https://liquidplatform.org/quantum?utm_source=github&utm_medium=readme).
