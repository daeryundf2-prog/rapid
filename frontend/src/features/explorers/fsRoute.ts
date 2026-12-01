import type { Route } from "../../router";

/** True when the route opens the file system explorer (folder or special node). */
export function fsExplorerOpen(route: Pick<Route, "collection" | "dir" | "special">): boolean {
  return route.collection === "files" && (route.dir !== undefined || Boolean(route.special));
}
