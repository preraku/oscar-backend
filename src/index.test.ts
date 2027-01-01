import { afterEach, describe, expect, it } from "bun:test";

import app, { type Env } from "./index";
import { parseLetterboxdName } from "./letterboxd";
import { letterboxdFilms } from "./letterboxdFilms";

const makeKVNamespace = (): KVNamespace => {
  // Per-test in-memory store so test runs are isolated and repeatable.
  const storage = new Map<string, string>();

  return {
    // The app under test reads user/movie records as plain text JSON.
    get: async (key: string) => storage.get(key) ?? null,
    getWithMetadata: async (key: string) => {
      const value = storage.get(key);
      if (value === undefined) {
        return { value: null, metadata: null };
      }
      return { value, metadata: null };
    },
    put: async (key: string, value: string | ArrayBuffer | ArrayBufferView) => {
      // Mirror KV behavior by accepting the value types allowed by Workers KV.
      if (typeof value === "string") {
        storage.set(key, value);
        return;
      }
      if (value instanceof ArrayBuffer) {
        storage.set(key, new TextDecoder().decode(value));
        return;
      }
      storage.set(
        key,
        new TextDecoder().decode(
          value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength)
        )
      );
    },
    delete: async (key: string) => {
      storage.delete(key);
    },
    list: async () => ({
      // Minimal shape needed by the app's admin listing routes.
      keys: Array.from(storage.keys()).map((name) => ({
        name,
        expiration: undefined,
        metadata: undefined,
      })),
      list_complete: true,
      cursor: "",
    }),
    // Tests only use get/put/delete/list/getWithMetadata, so we provide that subset.
  } as unknown as KVNamespace;
};

const makeEnv = (): Env => ({
  JWT_SECRET_KEY: "test-secret",
  ADMIN_USERNAME: "admin",
  ADMIN_PASSWORD: "admin-password",
  SALT_ROUNDS: "4",
  USERS: makeKVNamespace(),
  MOVIES: makeKVNamespace(),
});

const signup = async (env: Env, username: string, password: string): Promise<Response> => {
  return await app.fetch(
    new Request("http://localhost/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password }),
    }),
    env
  );
};

describe("signup password length guard", () => {
  it("accepts a password that is exactly 72 UTF-8 bytes", async () => {
    const env = makeEnv();
    const response = await signup(env, "exact72", "a".repeat(72));
    expect(response.status).toBe(201);
  });

  it("rejects a password that is longer than 72 UTF-8 bytes", async () => {
    const env = makeEnv();
    const response = await signup(env, "over72", "a".repeat(73));
    const body = (await response.json()) as { ok: boolean; message: string };

    expect(response.status).toBe(400);
    expect(body.ok).toBe(false);
    expect(body.message).toBe(
      "Password is too long. Please choose a shorter password."
    );
  });

  it("uses byte length (not character count) for multibyte passwords", async () => {
    const env = makeEnv();

    const okResponse = await signup(env, "emoji72", "🙂".repeat(18));
    expect(okResponse.status).toBe(201);

    const tooLongResponse = await signup(env, "emoji76", "🙂".repeat(19));
    expect(tooLongResponse.status).toBe(400);
  });
});

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** Stands in for Letterboxd. Returns the list of paths that were asked for. */
const fakeLetterboxd = (answer: (path: string) => number) => {
  const asked: string[] = [];
  globalThis.fetch = (async (input: string, init?: RequestInit) => {
    const { origin, pathname } = new URL(input);
    expect(origin).toBe("https://letterboxd.com");
    expect(init?.method).toBe("HEAD");
    asked.push(pathname);
    const status = answer(pathname);
    if (status === 0) throw new Error("Connection lost");
    return new Response(null, { status });
  }) as unknown as typeof fetch;
  return asked;
};

const signedIn = async () => {
  const env = makeEnv();
  const { token } = (await (await signup(env, "sam", "password")).json()) as {
    token: string;
  };
  const call = async (method: string, path: string, body?: unknown) => {
    const response = await app.fetch(
      new Request(`http://localhost${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}` },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      env
    );
    return { status: response.status, body: (await response.json()) as any };
  };
  return { env, call };
};

describe("letterboxd links", () => {
  it("has one for every film, none repeated", () => {
    const counts = Object.entries(letterboxdFilms).map(([y, f]) => [y, f.length]);
    expect(counts).toEqual([["2024", 53], ["2025", 50], ["2026", 50]]);
    const all = Object.values(letterboxdFilms).flat();
    expect(new Set(all).size).toBe(all.length);
    expect(all.every((film) => /^[a-z0-9-]+$/.test(film))).toBe(true);
  });
});

describe("letterboxd username", () => {
  it("accepts a name, an @name or a profile link", () => {
    for (const input of [
      "Filmfan",
      " @filmfan ",
      "letterboxd.com/filmfan",
      "https://letterboxd.com/filmfan/films/",
    ]) {
      expect(parseLetterboxdName(input)).toBe("filmfan");
    }
    for (const input of ["", "two words", "a/../b c", "é", null, 7]) {
      expect(parseLetterboxdName(input)).toBe(input === "a/../b c" ? "a" : null);
    }
  });

  it("is saved once Letterboxd knows it, and keeps the password working", async () => {
    const { env, call } = await signedIn();
    fakeLetterboxd(() => 200);
    expect((await call("GET", "/api/v1/letterboxd")).body.username).toBeNull();
    const saved = await call("PUT", "/api/v1/letterboxd", { username: "Filmfan" });
    expect(saved).toEqual({ status: 200, body: { ok: true, username: "filmfan" } });
    expect((await call("GET", "/api/v1/letterboxd")).body.username).toBe("filmfan");

    const login = await app.fetch(
      new Request("http://localhost/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: "sam", password: "password" }),
      }),
      env
    );
    expect(login.status).toBe(200);
  });

  it("isn't saved when it doesn't exist or Letterboxd won't say", async () => {
    const { call } = await signedIn();
    for (const [answer, status] of [[404, 404], [403, 502], [0, 502]]) {
      fakeLetterboxd(() => answer);
      const result = await call("PUT", "/api/v1/letterboxd", { username: "nobody" });
      expect(result.status).toBe(status);
    }
    expect((await call("GET", "/api/v1/letterboxd")).body.username).toBeNull();
  });
});

describe("letterboxd check", () => {
  const check = "/api/v1/letterboxd/check";

  it("returns the films with a page", async () => {
    const { call } = await signedIn();
    const asked = fakeLetterboxd((path) => (path.includes("sinners") ? 200 : 404));
    const { body } = await call("POST", check, {
      username: "filmfan",
      year: "2026",
      movies: [0, 1, 3],
    });
    expect(body).toEqual({ ok: true, logged: [3], stopped: false });
    expect(asked).toContain("/filmfan/film/sinners-2025/");
    expect(asked).toHaveLength(3);
  });

  it("stops asking once refused and keeps what it found", async () => {
    const { call } = await signedIn();
    for (const refusal of [429, 403, 500, 0]) {
      let count = 0;
      const asked = fakeLetterboxd(() => (++count <= 10 ? 200 : refusal));
      const { body } = await call("POST", check, {
        username: "filmfan",
        year: "2024",
        movies: Array.from({ length: 40 }, (_, id) => id),
      });
      expect(body.stopped).toBe(true);
      expect(body.logged).toHaveLength(10);
      expect(asked.length).toBeLessThanOrEqual(16);
    }
  });

  it("rejects films that don't exist, too many films and strangers", async () => {
    const { env, call } = await signedIn();
    const asked = fakeLetterboxd(() => 200);
    const ask = (year: unknown, movies: unknown, username = "filmfan") =>
      call("POST", check, { username, year, movies });
    expect((await ask("2026", [50])).status).toBe(400);
    expect((await ask("2026", [-1])).status).toBe(400);
    expect((await ask("2023", [1])).status).toBe(400);
    expect((await ask("constructor", [0])).status).toBe(400);
    expect((await ask("2026", "all")).status).toBe(400);
    expect((await ask("2026", [1], "not a name")).status).toBe(400);
    expect((await ask("2026", new Array(41).fill(1))).status).toBe(400);
    const stranger = await app.fetch(
      new Request(`http://localhost${check}`, { method: "POST", body: "{}" }),
      env
    );
    expect(stranger.status).toBe(401);
    expect(asked).toEqual([]);
  });
});

describe("adding and removing films", () => {
  const films = async (call: Awaited<ReturnType<typeof signedIn>>["call"]) =>
    Promise.all(
      ["2024", "2025", "2026"].map(
        async (year) => (await call("GET", `/api/v1/movies?year=${year}`)).body
      )
    );

  it("changes several years at once and leaves other films alone", async () => {
    const { call } = await signedIn();
    await call("POST", "/api/v1/movies", { year: "2026", movies: [5] });
    await call("PATCH", "/api/v1/movies", { add: { 2026: [5, 0], 2024: [52] } });
    expect(await films(call)).toEqual([[52], [], [5, 0]]);
    await call("PATCH", "/api/v1/movies", { remove: { 2026: [0], 2024: [52] } });
    expect(await films(call)).toEqual([[], [], [5]]);
  });

  it("never gives one person's films to another who has no saved list", async () => {
    const people = await Promise.all([signedIn(), signedIn(), signedIn()]);
    for (const { env } of people) await env.MOVIES.delete("sam");
    const [first, second, third] = people;
    await first.call("POST", "/api/v1/movies", { year: "2026", movies: [5] });
    await second.call("POST", "/api/v1/movies", { year: "2025", movies: [1] });
    await third.call("PATCH", "/api/v1/movies", { add: { 2024: [2] } });
    expect(await films(first.call)).toEqual([[], [], [5]]);
    expect(await films(second.call)).toEqual([[], [1], []]);
    expect(await films(third.call)).toEqual([[2], [], []]);
  });

  it("rejects anything that isn't a film", async () => {
    const { call } = await signedIn();
    for (const body of [{ add: { 2026: [50] } }, { add: [1] }, { remove: { 1999: [] } }]) {
      expect((await call("PATCH", "/api/v1/movies", body)).status).toBe(400);
    }
    expect(await films(call)).toEqual([[], [], []]);
  });
});
