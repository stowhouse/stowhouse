import type { Client, ClientOptions } from "openapi-fetch";
import type { components, operations, paths } from "./schema.js";

export type { components, operations, paths };

/** The schemas of the document by name, such as Schemas["Repository"]. */
export type Schemas = components["schemas"];

export type StowhouseClient = Client<paths>;

export interface StowhouseClientOptions extends Omit<ClientOptions, "baseUrl" | "headers"> {
  /** The server, such as "https://stowhouse.example.com". */
  baseUrl: string;
  /**
   * A token with the admin or the viewer scope, sent with each request, to an
   * http: URL too, where whoever is on the way can read it.
   */
  token?: string;
  /** More headers for each request. */
  headers?: Record<string, string>;
}

/**
 * Makes a client of the stowhouse admin API. Its GET, POST, PUT and DELETE
 * take a path of the document and its parameters, and answer
 * `{ data, error, response }`: data for a 2xx, error for any other status.
 *
 *     const api = createClient({ baseUrl: "https://stowhouse.example.com", token });
 *     const { data, error } = await api.GET("/api/v1/repositories/{name}", {
 *       params: { path: { name: "npm" } },
 *     });
 */
export function createClient(options: StowhouseClientOptions): StowhouseClient;
