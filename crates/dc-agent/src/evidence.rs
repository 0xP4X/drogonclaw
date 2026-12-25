const ENTRY_BODY_LIMIT: usize = 64 * 1024;
const LEDGER_BODY_LIMIT: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub tool: String,
    pub request: String,
    pub status: u16,
    pub body: String,
}

#[derive(Default, Debug)]
pub struct Ledger {
    entries: Vec<Entry>,
    stored_bytes: usize,
}

impl Ledger {
    pub fn add(&mut self, tool: &str, request: String, status: u16, body: String) -> String {
        let id = format!("E{}", self.entries.len() + 1);
        let mut body: String = body.chars().take(ENTRY_BODY_LIMIT).collect();
        if self.stored_bytes + body.len() > LEDGER_BODY_LIMIT {
            body.clear();
        }
        self.stored_bytes += body.len();
        self.entries.push(Entry { id: id.clone(), tool: tool.to_string(), request, status, body });
        id
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id.trim())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Ledger {
    pub fn since(&self, start: usize) -> &[Entry] {
        &self.entries[start.min(self.entries.len())..]
    }
}
