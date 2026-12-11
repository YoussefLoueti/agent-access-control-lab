use std::path::PathBuf;

use serde_json::{Map, Value, json};

use super::{ExecutionError, ExecutionResult, ToolExecutor};
use crate::authz::ToolRequest;

/// A tool executor backed by a local JSON file acting as a small "database".
///
/// Unlike `MockToolExecutor`, it performs real reads and writes against the
/// file: `read` returns the actual rows of a table, `delete` actually removes
/// a table and persists the change.
#[derive(Debug, Clone)]
pub struct FileToolExecutor {
    data_path: PathBuf,
}

impl FileToolExecutor {
    pub fn new(data_path: impl Into<PathBuf>) -> Self {
        Self {
            data_path: data_path.into(),
        }
    }

    /// Loads the data store as a map of table name -> rows.
    fn load(&self) -> Result<Map<String, Value>, ExecutionError> {
        let contents =
            std::fs::read_to_string(&self.data_path).map_err(|_| ExecutionError::DataStoreUnavailable)?;
        let value: Value =
            serde_json::from_str(&contents).map_err(|_| ExecutionError::DataStoreUnavailable)?;
        value
            .as_object()
            .cloned()
            .ok_or(ExecutionError::DataStoreUnavailable)
    }

    fn save(&self, data: &Map<String, Value>) -> Result<(), ExecutionError> {
        let serialized = serde_json::to_string_pretty(&Value::Object(data.clone()))
            .map_err(|_| ExecutionError::DataStoreUnavailable)?;
        std::fs::write(&self.data_path, serialized).map_err(|_| ExecutionError::DataStoreUnavailable)
    }

    fn read(&self, request: &ToolRequest, table: &str) -> Result<ExecutionResult, ExecutionError> {
        let data = self.load()?;
        let rows = data.get(table).ok_or(ExecutionError::TableNotFound)?;
        let count = rows.as_array().map(|rows| rows.len()).unwrap_or(0);

        let output = json!({
            "table": table,
            "rows": rows,
            "count": count,
            "message": "Read completed from the file-backed store"
        });

        Ok(ExecutionResult::new(request, output))
    }

    fn delete(&self, request: &ToolRequest, table: &str) -> Result<ExecutionResult, ExecutionError> {
        // shortcut: non-atomic read-modify-write, fine for a single-user demo;
        // upgrade to a lock or real store if concurrent writes are expected.
        let mut data = self.load()?;
        let removed = data.remove(table).ok_or(ExecutionError::TableNotFound)?;
        let count = removed.as_array().map(|rows| rows.len()).unwrap_or(0);
        self.save(&data)?;

        let output = json!({
            "table": table,
            "removed": true,
            "rows_removed": count,
            "message": "Table deleted from the file-backed store"
        });

        Ok(ExecutionResult::new(request, output))
    }
}

/// Extracts and validates the required `table` string argument.
fn table_arg(request: &ToolRequest) -> Result<String, ExecutionError> {
    let arguments = request
        .arguments()
        .as_object()
        .ok_or(ExecutionError::ExpectedObjectArguments)?;

    let table = arguments
        .get("table")
        .ok_or(ExecutionError::MissingTableArgument)?
        .as_str()
        .ok_or(ExecutionError::InvalidTableArgument)?;

    if table.trim().is_empty() {
        return Err(ExecutionError::InvalidTableArgument);
    }

    Ok(table.trim().to_owned())
}

impl ToolExecutor for FileToolExecutor {
    fn execute(&self, request: &ToolRequest) -> Result<ExecutionResult, ExecutionError> {
        match (request.tool().as_str(), request.operation().as_str()) {
            ("database", "read") => {
                let table = table_arg(request)?;
                self.read(request, &table)
            }
            ("database", "delete") => {
                let table = table_arg(request)?;
                self.delete(request, &table)
            }
            ("database", _) => Err(ExecutionError::UnsupportedOperation),
            _ => Err(ExecutionError::UnsupportedTool),
        }
    }
}
