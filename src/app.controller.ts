import { BadRequestException, Controller, Get, Query } from "@nestjs/common";
import { AppService } from "./app.service";
import { createHmac, randomBytes } from "crypto";

type TokenRecord = { token: string; userId: string; issuedAt: number; expiresAt: number };

// Stores
const TOKEN_STORE = new Map<string, TokenRecord>(); // key = token (raw)
const COUNTERS = new Map<string, number>(); // user -> counter

function storeVulnerableToken(rawToken: string, userId = 'lab-user', ttlMs = 10 * 60 * 1000) {
  const now = Date.now();
  TOKEN_STORE.set(rawToken, { token: rawToken, userId, issuedAt: now, expiresAt: now + ttlMs });
}




@Controller()
export class AppController {
  constructor(private readonly appService: AppService) {}

  @Get()
  getHello(): string {
    return this.appService.getHello();
  }



  
   @Get('reset-token')
  getResetToken(@Query('user') user = 'lab-user') {
    const current = COUNTERS.get(user) || 0;
    const next = current + 1;
    COUNTERS.set(user, next);
    const token = `${user}-${next}`; // INTENTIONAL weak pattern for exercise
    storeVulnerableToken(token, user);
    console.log('[VULNERABLE_SIMPLE] Generated token:', token);
    return { token };
  }

  @Get('validate')
  validate(@Query('token') token?: string) {
    if (!token) throw new BadRequestException('token missing');
    const rec = TOKEN_STORE.get(token);
    if (!rec) return { ok: false, valid: false, msg: 'invalid' };
    if (Date.now() > rec.expiresAt) {
      TOKEN_STORE.delete(token);
      return { ok: false, valid: false, msg: 'expired' };
    }
    // Keep token in store or remove? For demo we keep it to allow repeated tests.
    return { ok: true, valid: true, msg: 'VALID', userId: rec.userId };
  }

  // ========== SECURE ENDPOINTS (mitigation) ==========
  // Generates SECURE token (opaque, CSPRNG) stored as hash in TOKEN_STORE
  @Get('reset-token-safe')
  getResetTokenSafe(@Query('user') user = 'lab-user') {
    // 16 bytes = 128 bits
    const raw = randomBytes(16).toString('hex');
    //storeSecureToken(raw, user);
    console.log('[SAFE] Generated token (raw NOT stored):', raw, 'for user', user);
    return { token: raw }; // we return raw to client (as usual), but server stores hash only
  }

  // Validation endpoint for secure tokens. Requires token; optional user binding.
  @Get('validate-safe')
  validateSafe(@Query('token') token?: string, @Query('user') user?: string) {
    if (!token) throw new BadRequestException('token missing');
    //const res = validateSecureToken(token, user);
    //if (res.ok) return { ok: true, valid: true, msg: res.msg, userId: res.userId };
    // return { ok: false, valid: false, msg: res.msg };
  }

  // Utility: show store content (for lab only; do not expose in real systems)
  @Get('__lab_store')
  dumpStore() {
    const items: { key: string; rec: TokenRecord }[] = [];
    for (const [k, v] of TOKEN_STORE.entries()) items.push({ key: k, rec: v });
    return { count: items.length, items };
  }
}
