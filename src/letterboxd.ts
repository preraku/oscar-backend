import { letterboxdFilms } from "./letterboxdFilms";

/*
 * Letterboxd has no API we can use, but a member's page for a film
 * (letterboxd.com/<member>/film/<film>/) exists only if they've logged it. So
 * we ask whether each page is there. Films marked as watched but never logged
 * don't have one.
 */

const ORIGIN = "https://letterboxd.com";
const HEADERS = { "User-Agent": "film-checklist/1.0" };
const TIMEOUT_MS = 8000;

// Workers wait on six requests at a time, and the free plan allows 50 per call.
const AT_ONCE = 6;
export const MAX_FILMS_PER_CHECK = 40;

export const isYear = (year: string) => Object.hasOwn(letterboxdFilms, year);

export const isFilm = (year: string, id: unknown): id is number =>
  isYear(year) &&
  Number.isInteger(id) &&
  letterboxdFilms[year][id as number] !== undefined;

/** Accepts "Name", "@name" or a link to a profile. Null if it can't be a name. */
export const parseLetterboxdName = (input: unknown): string | null => {
  if (typeof input !== "string") return null;
  const name = input
    .trim()
    .replace(/^(https?:\/\/)?(www\.)?letterboxd\.com\//i, "")
    .replace(/^@/, "")
    .replace(/\/.*$/, "")
    .toLowerCase();
  return /^[a-z0-9_]{1,30}$/.test(name) ? name : null;
};

/** The status of a page, or null if Letterboxd couldn't be reached. */
const statusOf = async (path: string): Promise<number | null> => {
  try {
    const response = await fetch(`${ORIGIN}${path}`, {
      method: "HEAD",
      headers: HEADERS,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    return response.status;
  } catch {
    return null;
  }
};

/** Whether a page is there. Null for any answer but a plain yes or no. */
const exists = async (path: string): Promise<boolean | null> => {
  const status = await statusOf(path);
  if (status === 200) return true;
  if (status === 404) return false;
  return null;
};

export const memberExists = (name: string) => exists(`/${name}/rss/`);

/**
 * Which of these films the member has logged. Stops at the first refusal and
 * returns what it had found, so "stopped" means some films weren't checked.
 */
export const findLogged = async (name: string, year: string, ids: number[]) => {
  const waiting = [...ids];
  const logged: number[] = [];
  let stopped = false;

  const work = async () => {
    while (!stopped && waiting.length > 0) {
      const id = waiting.shift()!;
      const found = await exists(`/${name}/film/${letterboxdFilms[year][id]}/`);
      if (found === null) stopped = true;
      else if (found) logged.push(id);
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, work));

  return { logged: logged.sort((a, b) => a - b), stopped };
};
