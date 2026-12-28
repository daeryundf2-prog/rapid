import { useEffect, useMemo, useRef } from "react";
import { registerCommand } from "./adapter";
import { buildViewerCommands, type ViewerController } from "./commands";

export function useViewerCommands(controller: ViewerController) {
  const latest = useRef(controller);
  latest.current = controller;
  const commands = useMemo(
    () =>
      buildViewerCommands({
        getTarget: () => latest.current.getTarget(),
        getRow: () => latest.current.getRow?.() ?? null,
        openOriginal: () => latest.current.openOriginal(),
        copyHash: () => latest.current.copyHash(),
        copyPath: () => latest.current.copyPath(),
        copyCitation: () => latest.current.copyCitation(),
        copyRecordJson: () => latest.current.copyRecordJson(),
        recordJsonReason: () => latest.current.recordJsonReason(),
        mark: (action) => latest.current.mark(action),
        back: () => latest.current.back(),
        forward: () => latest.current.forward(),
        canBack: () => latest.current.canBack(),
        canForward: () => latest.current.canForward(),
      }),
    [],
  );
  useEffect(() => {
    const unregister = commands.map((command) => registerCommand(command));
    return () => {
      for (const off of unregister) off();
    };
  }, [commands]);
  return commands;
}
