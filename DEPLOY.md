# Deploy no homelab

Passo a passo para publicar o Whoop MCP em `https://whoop.degaki.me`, rodando no host `homelab` via Dockge,
exposto só por Cloudflare Tunnel. Nenhuma porta é aberta no roteador.

```
Claude.ai (IPs Anthropic) ──HTTPS──> Cloudflare (WAF) ──tunnel──> cloudflared ──rede whoop──> whoop-mcp:3000
Host (Life OS, futuro) ─────────────────────────────────────────> 127.0.0.1:3020
```

| Rota | Quem acessa | Proteção |
|---|---|---|
| `/mcp` | Servidores da Anthropic | WAF (só IPs da Anthropic) + Bearer token OAuth |
| `/oauth/*`, `/.well-known/*` | Seu navegador / Claude.ai | `AUTH_PASSWORD` no `/oauth/authorize` |
| `/callback` | Seu navegador (retorno do Whoop) | `state` de uso único, válido por 10 min |
| `/health` | Qualquer um | Só diz `ok` e se há token do Whoop |

---

## 1. Clonar a stack

No host:

```bash
cd /opt/stacks && sudo git clone https://github.com/degaki/whoop-mcp-server whoop-mcp && sudo chown -R degaki: whoop-mcp
```

O Dockge reconhece a stack `whoop-mcp` pelo `compose.yaml`.

## 2. Preencher o `.env`

1. Gere dois segredos (rode o comando uma vez para cada) e guarde cada um no 1Password:
   ```bash
   openssl rand -base64 48
   ```
   - `AUTH_PASSWORD`: a senha que você digita ao conectar o Claude.ai.
   - `ENCRYPTION_SECRET`: criptografa os tokens do Whoop em `data/whoop.db`. Se mudar, os tokens guardados viram lixo e é preciso reautorizar o Whoop.
2. No Dockge, abra a stack `whoop-mcp`, edite o `.env` com base no `.env.example`:
   - `WHOOP_CLIENT_ID` / `WHOOP_CLIENT_SECRET`: do app no Whoop Developer (passo 6).
   - `WHOOP_REDIRECT_URI=https://whoop.degaki.me/callback`
   - `PUBLIC_URL=https://whoop.degaki.me`
   - `AUTH_PASSWORD`, `ENCRYPTION_SECRET`: os gerados acima.
   - `DISPLAY_TZ_OFFSET_MIN=-180`
   - `TUNNEL_TOKEN`: vem do passo 3.
3. Feche o acesso ao arquivo:
   ```bash
   sudo chmod 600 /opt/stacks/whoop-mcp/.env
   ```

> O compose recusa subir se `AUTH_PASSWORD` ou `ENCRYPTION_SECRET` estiverem vazios.

## 3. Cloudflare Tunnel

1. Cloudflare → **Zero Trust → Networks → Tunnels** → **Create a tunnel** → tipo **Cloudflared** → nome `whoop-mcp`.
2. Na tela de instalação, escolha **Docker** e copie só o token (a parte depois de `--token`). Cole em `TUNNEL_TOKEN` no `.env`.
   Não rode o comando `docker run` que a Cloudflare sugere: o `cloudflared` já está no `compose.yaml`.
3. **Public Hostname** (ou "Published application routes"):
   - Subdomain: `whoop` · Domain: `degaki.me` · Path: vazio
   - Service: **HTTP** · URL: `whoop-mcp:3000`
4. Salve. A Cloudflare cria o registro DNS `whoop.degaki.me` sozinha.

## 4. Regra de WAF (antes do deploy)

Cloudflare → domínio `degaki.me` → **Security → WAF → Custom rules** → **Create rule**:

- Nome: `whoop-mcp: only Anthropic on /mcp`
- **Edit expression** e cole:
  ```
  (http.host eq "whoop.degaki.me" and starts_with(http.request.uri.path, "/mcp") and not ip.src in {160.79.104.0/21 153.61.208.0/20})
  ```
- Action: **Block** → **Deploy**.

As faixas são as de saída da Anthropic, conferidas em 2026-12-03 em
https://platform.claude.com/docs/en/api/ip-addresses. Se a página mudar, atualize a regra.

**Opcional (recomendado):** Security → WAF → **Rate limiting rules** → regra para
`(http.host eq "whoop.degaki.me" and starts_with(http.request.uri.path, "/oauth/"))`,
por IP, 20 requisições em 10 segundos → Block por 10 segundos.
Limita tentativas de senha e registros em massa no `/oauth/register`.

## 5. Deploy e testes

1. No Dockge: **Deploy** na stack `whoop-mcp`. Na primeira vez ele faz o build da imagem (alguns minutos).
2. Os dois containers (`whoop-mcp` e `whoop-cloudflared`) devem ficar **running**; `whoop-mcp` fica **healthy** em ~15 s.
   No painel do tunnel, o status deve ir para **Healthy**.
3. No host:
   ```bash
   curl -s localhost:3020/health
   ```
   Esperado: `{"status":"ok","authenticated":false}`.
4. De fora (celular no 4G, fora do Wi-Fi de casa):
   - `https://whoop.degaki.me/health` → mesmo JSON acima.
   - `https://whoop.degaki.me/mcp` → **página de bloqueio da Cloudflare** (403). Se aparecer `{"error":"invalid_token"}`, a regra de WAF não está pegando: revise o passo 4.
   - `https://whoop.degaki.me/.well-known/oauth-authorization-server` → JSON com endereços `https://whoop.degaki.me/...`.

## 6. Whoop Developer

Em https://developer.whoop.com, no app usado:
- **Redirect URI**: `https://whoop.degaki.me/callback` (remova o do Railway).
- **Scopes**: só leitura: `read:profile`, `read:body_measurement`, `read:cycles`, `read:recovery`, `read:sleep`, `read:workout`, além de `offline` (necessário para o refresh token).
- Se o client secret for novo, atualize `WHOOP_CLIENT_SECRET` no `.env` e faça redeploy.

## 7. Claude.ai

1. Claude.ai → **Settings → Connectors** → conector **Whoop** → troque a URL para `https://whoop.degaki.me/mcp`
   (se não der para editar, remova e adicione de novo como conector personalizado).
2. **Connect** → abre a página "Autorizar o Claude a acessar seu WHOOP MCP" → digite a `AUTH_PASSWORD` → Autorizar.
3. Numa conversa, peça: *"use get_auth_url do Whoop"*. Abra o link **em até 10 minutos**, faça login no Whoop e autorize.
   Deve aparecer "Authorization successful!". O sync de 90 dias roda em segundo plano (1–2 min).
   Se aparecer "Invalid or expired state", o link venceu ou o container reiniciou: peça `get_auth_url` de novo.
4. Confira: `curl -s localhost:3020/health` no host deve mostrar `"authenticated":true`. Depois peça *"get_today do Whoop"*.

**Se o conector falhar depois da regra de WAF:** Cloudflare → Security → **Events**, filtre por host `whoop.degaki.me`
e ação Block. Mande ao Claude os IPs bloqueados que vieram da Anthropic (o "ASN" ajuda a identificar).

## 8. Backup

`/opt/stacks/whoop-mcp/data/` já entra no Backrest (NAS + B2, criptografado) por estar em `/opt/stacks`.
O conteúdo é reconstruível: se o banco se perder, basta reconectar o Claude.ai e rodar `get_auth_url` de novo.
O `.env` também está em `/opt/stacks`; os segredos têm cópia no 1Password.

## 9. Uptime Kuma

Novo monitor:
- Tipo **HTTP(s) - Keyword**, URL `https://whoop.degaki.me/health`, intervalo 5 min.
- Keyword: `"authenticated":true`. Assim o alerta dispara também se os tokens do Whoop sumirem, e não só se o site cair.

## 10. Documentação da casa

Atualizar o **Plano de recuperação** e o **plano da infra (fase 7)** com:
- Stack `whoop-mcp` em `/opt/stacks/whoop-mcp` (containers `whoop-mcp`, `whoop-cloudflared`; rede `whoop-mcp_whoop`).
- Tunnel `whoop-mcp` na Cloudflare → `whoop.degaki.me` → `http://whoop-mcp:3000`.
- Regra de WAF "whoop-mcp: only Anthropic on /mcp" (e a de rate limiting, se criada).
- Porta `127.0.0.1:3020` no host (só localhost).
- Segredos no 1Password: `AUTH_PASSWORD`, `ENCRYPTION_SECRET`, `TUNNEL_TOKEN`, client id/secret do Whoop.
- Primeiro endereço público da casa.

---

## Operação

**Atualizar o código:**
```bash
cd /opt/stacks/whoop-mcp && git pull && docker compose up -d --build
```
O `/mcp` é stateless: restart e redeploy não derrubam o conector do Claude.ai.

**Logs:**
```bash
docker logs --tail 50 whoop-mcp
docker logs --tail 50 whoop-cloudflared
```

**Revogar tudo em emergência:** pare a stack no Dockge (ou apague o Public Hostname do tunnel na Cloudflare)
e troque `AUTH_PASSWORD`. Tokens OAuth já emitidos ficam em `data/whoop.db`; para invalidá-los, apague
`data/whoop.db*` com a stack parada (isso também apaga os tokens do Whoop: será preciso reautorizar).

**Life OS (futuro):** `127.0.0.1:3020/mcp` exige o mesmo Bearer token OAuth; `/health` é livre.
