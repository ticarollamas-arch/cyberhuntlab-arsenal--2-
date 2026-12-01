<p align="center">
  <img src="assets/banner.svg" alt="CyberHuntLab Arsenal" width="100%">
</p>

<p align="center">
  <!-- Troque pelo link da Vercel quando houver um site: -->
  <!-- <a href="https://SEU-SITE.vercel.app"><img src="https://img.shields.io/badge/Abrir%20o%20site-22D3EE?style=for-the-badge&logo=vercel&logoColor=white"></a> -->
  <img src="https://img.shields.io/badge/python-3.9%2B-8B5CF6?style=for-the-badge">
  <img src="https://img.shields.io/badge/depend%C3%AAncias-nenhuma-22D3EE?style=for-the-badge">
  <img src="https://img.shields.io/badge/uso-bug%20bounty%20autorizado-1E293B?style=for-the-badge">
</p>

# CyberHuntLab Arsenal

Ferramentas de **recon e auditoria** para bug bounty autorizado. Tudo em
Python puro (só biblioteca padrão), sem IA e sem API de terceiros — roda no
Termux, Linux, macOS e Windows com um comando. Uma CLI única (`chl`) reúne
todas as ferramentas.

A ideia não é "achar tudo" — nenhum scanner acha. A ideia é olhar os cantos
que as ferramentas populares deixam passar, com saída limpa e um relatório
pronto pra enviar.

## Segurança em primeiro lugar

Toda ferramenta que toca um alvo externo **exige um arquivo de escopo
autorizado** (`--scope scope.txt`) e se recusa a rodar sem ele. Alvos fora do
escopo são bloqueados, e você pode excluir hosts explicitamente com `!`.
Use apenas em sistemas para os quais você tem **autorização por escrito**.

## Instalação

```bash
git clone https://github.com/ticarollamas-arch/cyberhuntlab-arsenal--2-.git
cd cyberhuntlab-arsenal--2-
python3 chl.py            # lista as ferramentas
```

Opcional, para usar `chl` como comando global:

```bash
pip install -e .          # expõe o comando `chl`
```

## Uso

```bash
# 1. crie seu escopo autorizado (um alvo por linha)
cp examples/scope.txt scope.txt

# 2. rode uma ferramenta
python3 chl.py headers https://alvo-autorizado.com --scope scope.txt

# 3. salve os achados e gere o relatório
python3 chl.py headers alvo.com --scope scope.txt --out h.json
python3 chl.py secrets ./codigo --out s.json
python3 chl.py report h.json s.json --target alvo.com --out relatorio.md
```

### Formato do escopo (`scope.txt`)

```
example.com          # o domínio e todos os subdomínios
api.example.com      # apenas esse host
*.example.com        # qualquer subdomínio
192.0.2.0/24         # faixa de IP
!admin.example.com   # EXCLUSÃO (tem prioridade sobre tudo)
```

## Ferramentas (18 e crescendo)

| Ferramenta | O que faz |
|---|---|
| `headers` | Audita cabeçalhos de segurança (CSP, HSTS, X-Frame, cookies) |
| `tls` | Audita certificado e protocolos TLS fracos |
| `cors` | Detecta CORS permissivo (origem refletida, `null`, credenciais) |
| `secrets` | Varre pasta/`.zip` por chaves e tokens vazados (regex + entropia) |
| `jsendpoints` | Extrai endpoints de API e caminhos escondidos de arquivos JS |
| `dns` | Resolve registros e aponta CNAME suspeito |
| `exposed` | Procura `.git`, `.env`, backups e painéis expostos |
| `takeover` | Verifica subdomínio órfão por assinatura de serviço |
| `ports` | Scan TCP das portas mais comuns |
| `report` | Gera relatório `.md` (impacto, passos, CVSS, correção) |
| `redirects` | Testa open redirect em parâmetros comuns |
| `methods` | Métodos HTTP perigosos habilitados (PUT, DELETE, TRACE) |
| `cookies` | Flags de cookie (Secure, HttpOnly, SameSite, prefixos) |
| `email` | SPF e DMARC do domínio (spoofing de e-mail) |
| `subenum` | Subdomínios por transparência de certificados (crt.sh) |
| `wayback` | URLs históricas (archive.org) — endpoints esquecidos |
| `clickjack` | Proteção contra clickjacking |
| `waf` | Identifica WAF/CDN pela resposta |

Cada ferramenta tem um banner em `assets/tools/<nome>.svg` para usar nos posts.

## Publicar no GitHub

A partir da sua máquina (a sessão do Claude não tem permissão para criar repositórios):

```bash
export GITHUB_TOKEN=ghp_seutoken        # token com escopo 'repo'
python3 publish.py --repo cyberhuntlab-arsenal --public
```

O script cria o repositório (público ou privado) e envia tudo de uma vez.
O token é lido do ambiente — **nunca** fica no código.

## Uso responsável

Este arsenal é para **testes autorizados** (programas de bug bounty, pentest
com contrato, seus próprios sistemas). Testar sistemas de terceiros sem
autorização é crime na maioria dos países. A responsabilidade pelo uso é de
quem executa.

## Licença

MIT — veja [LICENSE](LICENSE).
