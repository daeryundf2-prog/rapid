/** WHY: verifies the 사용자 행위 tree node's artifact-evidence category counts (model §3). */
import { describe, expect, it } from "vitest";
import type { RunTree } from "../../api/runs";
import { DOMAINS, USER_ACTIVITY_CATEGORY_NODES } from "./domains";
import { buildTreeModel } from "./model";
import { NO_USER_ACTIVITY_REASON } from "./model/domainCounts";
import { findTreeNode } from "./model/questions";
import type { TreeModelNode } from "./model/types";

function runTree(withNode: boolean): RunTree {
  return {
    run_id: "r1",
    root: {},
    nodes: [
      {
        id: "artifacts",
        label: "아티팩트",
        count: 0,
        collection: "artifacts",
      },
      ...(withNode
        ? [
            {
              id: "user-activity",
              label: "사용자 행위",
              count: 2,
              collection: "user-activity",
              children: [
                {
                  id: "user-activity:document-open",
                  label: "문서 열람",
                  count: 0,
                  collection: "user-activity",
                  kind: "document-open",
                },
                {
                  id: "user-activity:program-presence",
                  label: "프로그램 존재 흔적(실행 증거 아님)",
                  count: 3,
                  collection: "user-activity",
                  kind: "program-presence",
                },
                {
                  id: "user-activity:program-execution",
                  label: "프로그램 실행",
                  count: 0,
                  collection: "user-activity",
                  kind: "program-execution",
                },
                {
                  id: "user-activity:web-visit",
                  label: "웹 방문",
                  count: 1,
                  collection: "user-activity",
                  kind: "web-visit",
                },
                {
                  id: "user-activity:download",
                  label: "다운로드",
                  count: 0,
                  collection: "user-activity",
                  kind: "download",
                },
                {
                  id: "user-activity:usb-connect",
                  label: "USB 연결",
                  count: 0,
                  collection: "user-activity",
                  kind: "usb-connect",
                },
                {
                  id: "user-activity:logon",
                  label: "로그온",
                  count: 1,
                  collection: "user-activity",
                  kind: "logon",
                },
                {
                  id: "user-activity:file-delete",
                  label: "파일 삭제",
                  count: 0,
                  collection: "user-activity",
                  kind: "file-delete",
                },
              ],
            },
          ]
        : []),
    ],
  } as unknown as RunTree;
}

function userActivityDomain(tree: RunTree): TreeModelNode {
  const domain = findTreeNode(buildTreeModel({ tree }), "domain:user-activity");
  if (!domain) throw new Error("no user-activity domain");
  return domain;
}

function node(domain: TreeModelNode, id: string): TreeModelNode {
  const found = domain.children?.find((child) => child.id === `domain:user-activity:${id}`);
  if (!found) throw new Error(`no node ${id}`);
  return found;
}

describe("사용자 행위 tree node", () => {
  it("lists every action category, 0-count categories included", () => {
    const ids = USER_ACTIVITY_CATEGORY_NODES.map((item) => item.id);
    expect(ids).toEqual([
      "ua-document-open",
      "ua-folder-open",
      "ua-program-execution",
      "ua-program-presence",
      "ua-web-visit",
      "ua-download",
      "ua-usb-connect",
      "ua-logon",
      "ua-file-delete",
    ]);
    const domain = DOMAINS.find((d) => d.id === "user-activity");
    expect(domain?.label).toBe("사용자 행위");
    expect(domain?.nodes).toHaveLength(9);
  });

  it("reads each category's count from /tree user-activity:<id>, 0 included", () => {
    const domain = userActivityDomain(runTree(true));
    expect(node(domain, "ua-web-visit").count).toBe(1);
    expect(node(domain, "ua-logon").count).toBe(1);
    expect(node(domain, "ua-program-presence").count).toBe(3);
    expect(node(domain, "ua-program-execution").count).toBe(0);
    expect(node(domain, "ua-document-open").count).toBe(0);
    expect(node(domain, "ua-usb-connect").count).toBe(0);
  });

  it("a category or view with an unread output is neither 0 nor hidden, and says why", () => {
    const reason = "확인 못 함: windows-registry 내용이 잘렸거나 깨졌습니다";
    const unread = {
      unreadable_outputs: [{ kind: "windows-registry", reason: "내용이 잘렸거나 깨졌습니다" }],
      reason,
    };
    const tree = runTree(true);
    // WHY: the server leaves `count` out of a node without a readable evidence row (api/app/unread_outputs.py mark_unread_node).
    for (const child of tree.nodes.find((n) => n.id === "user-activity")?.children ?? []) {
      Object.assign(child, unread, { count: child.count || undefined });
    }
    tree.nodes.push({ id: "installed-programs", label: "설치 프로그램", ...unread } as never);
    const domain = userActivityDomain(tree);
    const lost = { count: "—", marker: "확인 못 함", note: reason };
    expect(node(domain, "ua-document-open")).toMatchObject(lost);
    expect(node(domain, "ua-document-open").hiddenReason).toBeUndefined();
    expect(node(domain, "ua-program-presence")).toMatchObject({
      count: 3,
      marker: "일부만 읽음",
      note: reason,
    });
    const programs = findTreeNode(buildTreeModel({ tree }), "domain:installed-programs");
    expect(programs).toMatchObject(lost);
    expect(programs?.disabledReason).toBeUndefined();
  });

  it("is hidden with a Korean reason when the run has no user-activity node", () => {
    const domain = userActivityDomain(runTree(false));
    const webVisit = node(domain, "ua-web-visit");
    expect(webVisit.count).toBe(0);
    expect(webVisit.disabledReason).toBe(NO_USER_ACTIVITY_REASON);
  });

  it("every category node's target opens its own user-activity collection kind", () => {
    const domain = userActivityDomain(runTree(true));
    const webVisit = node(domain, "ua-web-visit");
    expect(webVisit.target).toMatchObject({ collection: "user-activity", kind: "web-visit" });
  });
});
