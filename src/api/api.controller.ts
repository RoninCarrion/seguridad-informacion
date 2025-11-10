import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpException,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
} from "@nestjs/common";
import { randomBytes } from "crypto";
// Base de datos simulada de usuarios
const USERS_DB = {
  "user1": {
    username: "user1",
    password: "Pass123!",
    email: "user1@example.com",
    phone: "+1-555-0101",
  },
  "user2": {
    username: "user2",
    password: "Secret456",
    email: "user2@example.com",
    phone: "+1-555-0102",
  },
  "admin": {
    username: "admin",
    password: "Admin@2024",
    email: "admin@example.com",
    phone: "+1-555-0100",
  },
};

// Almacenamiento de tokens en memoria
const validTokens = new Map<string, { username: string; createdAt: number }>();

// Semilla para el generador pseudo-aleatorio inseguro (Linear Congruential Generator)
class InsecureLCG {
  private state: number;
  private readonly a = 1103515245;
  private readonly c = 12345;
  private readonly m = Math.pow(2, 31);

  constructor(seed: number) {
    this.state = seed;
  }

  next(): number {
    this.state = (this.a * this.state + this.c) % this.m;
    return this.state;
  }

  nextInRange(min: number, max: number): number {
    return min + (this.next() % (max - min));
  }
}

// Instancia global del generador inseguro
const lcg = new InsecureLCG(12345);

@Controller("api")
export class ApiController {
  @Post("token/insecure")
  generateInsecureToken(@Query("username") username: string) {
    if (!username || !USERS_DB[username]) {
      throw new HttpException("Usuario no encontrado", HttpStatus.NOT_FOUND);
    }

    // VULNERABILIDAD: Uso de Linear Congruential Generator (predecible)
    // Generar 3 números del LCG y combinarlos
    const part1 = lcg.next();
    const part2 = lcg.next();

    // Crear token de 16 dígitos
    const tokenValue = (part1 + part2) % 10000000000000000;
    const token = tokenValue.toString().padStart(16, "0");

    validTokens.set(token, {
      username,
      createdAt: Date.now(),
    });

    return {
      token,
      type: "insecure",
      username,
      message: "⚠️ Token generado con método INSEGURO",
      hint: "Este token usa Linear Congruential Generator (LCG) - predecible",
      algorithm: "LCG: state = (a * state + c) % m",
    };
  }

  // ============================================
  // GENERADOR DE TOKENS SEGUROS
  // ============================================
  @Post("token/secure")
  generateSecureToken(@Query("username") username: string) {
    if (!username || !USERS_DB[username]) {
      throw new HttpException("Usuario no encontrado", HttpStatus.NOT_FOUND);
    }

    // Generación SEGURA usando crypto
    const token = randomBytes(32).toString("hex");

    validTokens.set(token, {
      username,
      createdAt: Date.now(),
    });

    return {
      token,
      type: "secure",
      username,
      message: "✅ Token generado con método SEGURO",
      hint: "Este token usa crypto.randomBytes() - criptográficamente seguro",
    };
  }

  // ============================================
  // ENDPOINT PARA OBTENER EL ESTADO DEL LCG (DEBUGGING)
  // ============================================
  @Get("debug/lcg-state")
  getLCGState() {
    return {
      currentState: lcg["state"],
      algorithm: {
        a: lcg["a"],
        c: lcg["c"],
        m: lcg["m"],
        formula: "next_state = (a * state + c) % m",
      },
      warning: "⚠️ En producción, NUNCA expongas esta información",
    };
  }

  // ============================================
  // VALIDADOR DE TOKENS
  // ============================================
  @Get("token/validate")
  validateToken(@Headers("authorization") authHeader: string) {
    const token = authHeader?.replace("Bearer ", "");

    if (!token) {
      throw new HttpException(
        "Token no proporcionado",
        HttpStatus.UNAUTHORIZED,
      );
    }

    const tokenData = validTokens.get(token);

    if (!tokenData) {
      throw new HttpException(
        "Token inválido o expirado",
        HttpStatus.UNAUTHORIZED,
      );
    }

    // Expiración de 1 hora
    const isExpired = Date.now() - tokenData.createdAt > 3600000;

    if (isExpired) {
      validTokens.delete(token);
      throw new HttpException("Token expirado", HttpStatus.UNAUTHORIZED);
    }

    return {
      valid: true,
      username: tokenData.username,
      createdAt: new Date(tokenData.createdAt).toISOString(),
    };
  }

  // ============================================
  // ENDPOINTS PROTEGIDOS - INFORMACIÓN DE USUARIOS
  // ============================================

  private verifyToken(authHeader: string): string {
    const token = authHeader?.replace("Bearer ", "");

    if (!token) {
      throw new HttpException(
        "Token no proporcionado",
        HttpStatus.UNAUTHORIZED,
      );
    }

    const tokenData = validTokens.get(token);

    if (!tokenData || Date.now() - tokenData.createdAt > 3600000) {
      throw new HttpException(
        "Token inválido o expirado",
        HttpStatus.UNAUTHORIZED,
      );
    }

    return tokenData.username;
  }

  @Get("user/profile")
  getUserProfile(@Headers("authorization") authHeader: string) {
    const username = this.verifyToken(authHeader);
    const user = USERS_DB[username];

    return {
      username: user.username,
      email: user.email,
      phone: user.phone,
    };
  }

  @Get("user/credentials")
  getUserCredentials(@Headers("authorization") authHeader: string) {
    const username = this.verifyToken(authHeader);
    const user = USERS_DB[username];

    return {
      username: user.username,
      password: user.password,
      warning: "🔒 Información sensible - Solo para demostración",
    };
  }

  @Get("users/list")
  getAllUsers(@Headers("authorization") authHeader: string) {
    const username = this.verifyToken(authHeader);

    // Solo admin puede ver todos los usuarios
    if (username !== "admin") {
      throw new HttpException(
        "Acceso denegado - Solo administradores",
        HttpStatus.FORBIDDEN,
      );
    }

    return {
      users: Object.keys(USERS_DB),
      count: Object.keys(USERS_DB).length,
      details: USERS_DB,
    };
  }

  // ============================================
  // INFORMACIÓN DEL SISTEMA
  // ============================================
  @Get("info")
  getSystemInfo() {
    return {
      endpoints: {
        insecure: "POST /api/token/insecure?username=user1",
        secure: "POST /api/token/secure?username=user1",
        validate:
          "GET /api/token/validate (Header: Authorization: Bearer TOKEN)",
        profile: "GET /api/user/profile (Header: Authorization: Bearer TOKEN)",
        credentials:
          "GET /api/user/credentials (Header: Authorization: Bearer TOKEN)",
        usersList:
          "GET /api/users/list (Header: Authorization: Bearer TOKEN - Solo admin)",
        debug: "GET /api/debug/lcg-state (Ver estado interno del generador)",
      },
      availableUsers: Object.keys(USERS_DB),
      vulnerabilities: [
        "Linear Congruential Generator (LCG) es predecible",
        "Si conoces 2-3 tokens consecutivos, puedes predecir los siguientes",
        "El estado interno avanza de forma determinística",
        "Los parámetros del LCG son conocidos (estándar)",
      ],
      attackStrategy:
        "Recolecta tokens, calcula el estado del LCG, predice futuros tokens",
    };
  }

  @Get("stats")
  getStats() {
    return {
      activeTokens: validTokens.size,
      tokensInMemory: Array.from(validTokens.keys()).slice(0, 5),
      timestamp: Date.now(),
    };
  }
}
