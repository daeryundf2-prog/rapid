// WHY: jsdom reports 0x0 for unlaid-out elements, which would overwrite initialRect and mount zero virtual rows in tests.
import { observeElementRect, type Rect, type Virtualizer } from "@tanstack/react-virtual";

export function observeScrollRect<T extends Element>(
  instance: Virtualizer<T, Element>,
  cb: (rect: Rect) => void,
) {
  return observeElementRect(instance, (rect) => {
    if (rect.height > 0 || rect.width > 0) cb(rect);
  });
}
