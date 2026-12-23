//! XML preview of a decoded event element.

use super::{Element, Item};

/// Python `html.escape(text, quote)`.
fn html_escape(text: &str, quote: bool, out: &mut String) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote => out.push_str("&quot;"),
            '\'' if quote => out.push_str("&#x27;"),
            _ => out.push(character),
        }
    }
}

struct XmlWriter {
    out: String,
    chars: usize,
    limit: usize,
}

impl XmlWriter {
    /// Append and report whether the output is still under the limit.
    fn emit(&mut self, text: &str) -> bool {
        self.out.push_str(text);
        self.chars += text.chars().count();
        self.chars < self.limit
    }

    fn walk(&mut self, node: &Element) -> bool {
        let mut open = String::with_capacity(node.name.len() + 2);
        open.push('<');
        open.push_str(&node.name);
        for (name, found) in &node.attrs {
            open.push(' ');
            open.push_str(name);
            open.push_str("=\"");
            html_escape(&found.text, true, &mut open);
            open.push('"');
        }
        if node.children.is_empty() {
            open.push_str("/>");
            return self.emit(&open);
        }
        open.push('>');
        if !self.emit(&open) {
            return false;
        }
        for child in &node.children {
            match child {
                Item::Elem(element) => {
                    if !element.omitted && !self.walk(element) {
                        return false;
                    }
                }
                Item::Val(found) => {
                    let mut escaped = String::with_capacity(found.text.len());
                    html_escape(&found.text, false, &mut escaped);
                    if !self.emit(&escaped) {
                        return false;
                    }
                }
            }
        }
        self.emit(&format!("</{}>", node.name))
    }
}

/// Python `render_evtx_element_xml` (first `limit` characters).
pub(super) fn render_element_xml(element: &Element, limit: usize) -> String {
    let mut writer = XmlWriter {
        out: String::new(),
        chars: 0,
        limit,
    };
    writer.walk(element);
    if writer.chars > limit {
        if let Some((cut, _)) = writer.out.char_indices().nth(limit) {
            writer.out.truncate(cut);
        }
    }
    writer.out
}
