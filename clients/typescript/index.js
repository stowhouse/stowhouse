import createFetchClient from "openapi-fetch";

/** Makes a client of the stowhouse at baseUrl; index.d.ts describes it. */
export function createClient({ token, headers, ...options }) {
  const authorization = token === undefined ? {} : { Authorization: `Bearer ${token}` };
  return createFetchClient({ ...options, headers: { ...authorization, ...headers } });
}
