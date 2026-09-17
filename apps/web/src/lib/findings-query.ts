import { ApiError } from "./api";
import { serverApi } from "./server-api";
import type { ApiFinding, Paginated } from "./types";

export async function listAllFindings(query: string, maxPages = 5): Promise<ApiFinding[]> {
  const prefix = query ? `${query}&` : "";
  const first = await serverApi<Paginated<ApiFinding>>(`/v1/findings?${prefix}page=1&pageSize=100`);
  const items = [...first.items];
  const pages = Math.min(maxPages, Math.max(1, Math.ceil(first.total / 100)));
  for (let page = 2; page <= pages; page += 1) {
    const next = await serverApi<Paginated<ApiFinding>>(`/v1/findings?${prefix}page=${page}&pageSize=100`);
    items.push(...next.items);
  }
  return items;
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError;
}
