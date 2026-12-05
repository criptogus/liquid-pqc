# Liquid PQC

**Seu site e seu código estão prontos para o computador quântico?** Descubra em 1 minuto, de graça.

*[English below](#english)*

Liquid PQC é um scanner open source de prontidão pós-quântica. Ele testa se o seu site já usa troca de chaves pós-quântica e varre o seu código atrás de criptografia que um computador quântico vai quebrar (RSA, ECDSA, ECDH, Diffie-Hellman). No fim, você recebe uma nota de A a F e o que trocar.

```bash
pip install git+https://github.com/criptogus/liquid-pqc
liquid-pqc --site suaempresa.com.br --path .
```

Para `--site`, instale OpenSSL 3.5+ com suporte aos grupos híbridos (ou indique
o executável com `--openssl`). O scan de código não precisa desse backend.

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

## Confiabilidade e automação (v0.1)

O resultado é uma **triagem no escopo examinado**, não uma certificação de prontidão.
A nota só é calculada quando todas as análises solicitadas terminam. Pasta inválida,
nenhum arquivo elegível, arquivo elegível inacessível/grande demais ou TLS inconclusivo
produzem `score: null`, `grade: null` e saída **2**. O JSON (`schema_version: "1.1"`)
expõe `status` e `coverage`, incluindo contagens, exclusões e erros. `code` continua
sendo a lista de achados. Diretórios de dependências/build e extensões não suportadas
ficam fora do escopo; são contabilizados como excluídos. A lista vazia de achados
não demonstra ausência de criptografia vulnerável.

Códigos de saída: **0** análise concluída e política atendida; **1** nota abaixo de
`--fail-under`; **2** erro operacional ou resultado inconclusivo. Exportações CBOM
são bloqueadas em análises incompletas. O CBOM contém famílias de regras detectadas,
todas as suas ocorrências e evidências TLS; não é um inventário exaustivo de algoritmos.

### Backend TLS

O scan de site requer **OpenSSL 3.5+** com os dois grupos híbridos disponíveis.
Não usa mensagens TLS ou chaves construídas manualmente. Um resultado positivo exige
handshake TLS 1.3 completo, validação da cadeia, hostname/IP e grupo negociado.

```bash
liquid-pqc --site exemplo.com --openssl /caminho/para/openssl
liquid-pqc --site https://interno.exemplo:8443 --cafile ca-interna.pem
```

Backend ausente/antigo, timeout, falha de confiança e resposta inválida são
**inconclusivos**, não ausência de suporte PQ. Cada tentativa aparece em `tls.probes`.
Uma rejeição explícita indica apenas que aquela tentativa foi rejeitada. Uma conexão
com grupo forçado confirma suporte, não a preferência dos clientes comuns. O scan
faz conexões ao alvo; o código-fonte é analisado localmente.

### Validar alterações

```bash
python -m pip install '.[test]'
python scripts/validate.py --openssl /caminho/para/openssl --output validation-report.json
```

O comando exige testes sem skips, handshakes locais reais dos dois grupos híbridos,
validação de CBOM e instalação/smoke test do wheel. O relatório agrega os resultados;
saída 0 só ocorre se todas as verificações passarem. A CI também cobre Python 3.9,
3.12 e 3.14, sem depender de um site público.
