//! Strict, read-only UNØ record view plan constructed by Rust from a host-provided
//! typed stream. The host owns authentication/decryption. Wasm revalidates
//! schema, ordering, field types and sizes before returning display-only JSON.
use super::{
    parse_record_schema, raw_record_value, FieldDef, GenericRecord, UnResult, Value,
    MAX_LIST, MAX_RECORD_FIELDS, MAX_RECORD_ID,
};
use super::web::escaped_json;

#[derive(Default, Debug)]
pub struct ReadonlyPlan {
    fields: Vec<FieldDef>,
    rows: Vec<GenericRecord>,
    pending: Option<GenericRecord>,
    last_id: u32,
}
impl ReadonlyPlan {
    pub fn new() -> Self { Self::default() }
    pub fn field(&mut self, definition: &str) -> UnResult<()> {
        if self.pending.is_some() || !self.rows.is_empty() {
            return Err("Readonly schema must precede records".into());
        }
        if self.fields.len() >= MAX_RECORD_FIELDS {
            return Err("Readonly field quota exceeded".into());
        }
        let mut specs = self.fields.iter()
            .map(|f| format!("{}:{}", f.name, f.kind.as_str()))
            .collect::<Vec<_>>();
        specs.push(definition.to_string());
        self.fields = parse_record_schema(&specs)?.fields;
        Ok(())
    }
    pub fn start_row(&mut self, id: u32) -> UnResult<()> {
        if self.fields.is_empty() || self.pending.is_some() ||
            self.rows.len() >= MAX_LIST ||
            id <= self.last_id || id > MAX_RECORD_ID {
            return Err("Invalid or out-of-order readonly record ID".into());
        }
        self.pending = Some(GenericRecord{id, values: Vec::new()});
        Ok(())
    }
    pub fn value(&mut self, text: &str) -> UnResult<()> {
        let pending = self.pending.as_mut()
            .ok_or("No active readonly record")?;
        let field = self.fields.get(pending.values.len())
            .ok_or("Too many readonly record fields")?;
        pending.values.push(raw_record_value(&field.kind, text)?);
        Ok(())
    }
    pub fn finish_row(&mut self) -> UnResult<()> {
        let pending=self.pending.as_ref().ok_or("No active readonly record")?;
        if pending.values.len() != self.fields.len() {
            return Err("Incomplete readonly record".into());
        }
        let row=self.pending.take().ok_or("No active readonly record")?;
        self.last_id=row.id;
        self.rows.push(row);
        Ok(())
    }
    pub fn authorized_snapshot(&self)->UnResult<super::RecordSet> {
        if self.fields.is_empty() || self.pending.is_some() {
            return Err("Readonly capability is incomplete".into());
        }
        Ok(super::RecordSet{
            fields:self.fields.clone(),
            rows:self.rows.clone(),
            next_id:self.last_id.saturating_add(1)
        })
    }
    pub fn view_json(&self) -> UnResult<String> {
        if self.fields.is_empty() || self.pending.is_some() {
            return Err("Readonly plan is incomplete".into());
        }
        let mut out=String::from(
            "{\"version\":1,\"readonly\":true,\"nodes\":[{\"kind\":\"readonly-recordset\",\"fields\":["
        );
        for (i,field) in self.fields.iter().enumerate() {
            if i>0 {out.push(',');}
            out.push_str("{\"name\":");
            out.push_str(&escaped_json(&field.name));
            out.push_str(",\"type\":");
            out.push_str(&escaped_json(field.kind.as_str()));
            out.push('}');
        }
        out.push_str("],\"rows\":[");
        for (i,row) in self.rows.iter().enumerate() {
            if i>0 {out.push(',');}
            out.push_str("{\"id\":");
            out.push_str(&row.id.to_string());
            out.push_str(",\"values\":[");
            for (j,value) in row.values.iter().enumerate() {
                if j>0 {out.push(',');}
                match value {
                    Value::Text(s) => out.push_str(&escaped_json(s)),
                    Value::Int(n) => out.push_str(&n.to_string()),
                    Value::Bool(b) => out.push_str(if *b {"true"}else{"false"}),
                    _ => return Err("Nested readonly values are forbidden".into()),
                }
            }
            out.push_str("]}");
            if out.len()>128*1024 {
                return Err("Readonly display exceeds output quota".into());
            }
        }
        out.push_str("]}]}");
        if out.len()>128*1024 {return Err("Readonly display exceeds output quota".into());}
        Ok(out)
    }
}
/// Serialize the inner node body (without its trailing object brace) for the
/// general UNØ BrowserSession view renderer, which owns the final closing brace.
pub fn render_readonly_rows(fields:&[FieldDef],rows:&[GenericRecord])->UnResult<String> {
    if fields.is_empty() || fields.len()>MAX_RECORD_FIELDS || rows.len()>MAX_LIST {
        return Err("Readonly display quota exceeded".into());
    }
    let mut out=String::from("{\"kind\":\"readonly-recordset\",\"fields\":[");
    for (index,field) in fields.iter().enumerate() {
        if index>0 {out.push(',');}
        out.push_str("{\"name\":");
        out.push_str(&escaped_json(&field.name));
        out.push_str(",\"type\":");
        out.push_str(&escaped_json(field.kind.as_str()));
        out.push('}');
    }
    out.push_str("],\"rows\":[");
    let mut last_id=0u32;
    for (index,row) in rows.iter().enumerate() {
        if row.id<=last_id || row.id>MAX_RECORD_ID || row.values.len()!=fields.len() {
            return Err("Invalid readonly display records".into());
        }
        last_id=row.id;
        if index>0 {out.push(',');}
        out.push_str("{\"id\":");out.push_str(&row.id.to_string());
        out.push_str(",\"values\":[");
        for (position,(field,value)) in fields.iter().zip(&row.values).enumerate() {
            super::validate_record_value(&field.kind,value)?;
            if position>0 {out.push(',');}
            match value {
                Value::Text(s) => out.push_str(&escaped_json(s)),
                Value::Bool(b) => out.push_str(if *b {"true"}else{"false"}),
                Value::Int(n) => out.push_str(&n.to_string()),
                _ => return Err("Nested readonly values forbidden".into())
            }
        }
        out.push_str("]}");
        if out.len()>128*1024 {return Err("Readonly display exceeds output quota".into());}
    }
    out.push(']');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn readonly_strict_schema_typed_rows_and_plan() {
        let mut p=ReadonlyPlan::new();
        p.field("name:text").unwrap();p.field("age:int").unwrap();p.field("active:bool").unwrap();
        p.start_row(1).unwrap();
        p.value("<img src=x onerror=alert(1)>").unwrap();
        p.value("37").unwrap();p.value("true").unwrap();p.finish_row().unwrap();
        p.start_row(3).unwrap();
        p.value("Lin").unwrap();p.value("-25").unwrap();p.value("false").unwrap();
        p.finish_row().unwrap();
        let s=p.view_json().unwrap();
        assert!(s.contains("\"readonly\":true"));
        assert!(s.contains("\"id\":3"));
        assert!(s.contains("<img src=x onerror=alert(1)>"));
        assert!(s.contains("\"age\""));
    }
    #[test] fn readonly_id_reuse_unsorted_incomplete_rejected() {
        let mut p=ReadonlyPlan::new();
        assert!(p.start_row(1).is_err());
        p.field("name:text").unwrap();
        p.start_row(1).unwrap();
        assert!(p.finish_row().is_err());
        assert!(p.start_row(2).is_err());
        assert!(p.view_json().is_err());
        p.value("A").unwrap();p.finish_row().unwrap();
        assert!(p.start_row(1).is_err());
        assert!(p.start_row(4097).is_err());
        p.start_row(3).unwrap();p.value("B").unwrap();p.finish_row().unwrap();
        assert_eq!(p.rows.iter().map(|r|r.id).collect::<Vec<_>>(),vec![1,3]);
    }
    #[test] fn readonly_invalid_schema_wrong_types_quotas() {
        let mut p=ReadonlyPlan::new();
        assert!(p.field("invalid:json").is_err());
        p.field("n:int").unwrap();
        assert!(p.field("n:int").is_err());
        p.start_row(1).unwrap();
        assert!(p.value("NaN").is_err());
        assert!(p.value("9007199254740992").is_err());
        p.value("3").unwrap();
        assert!(p.value("extra").is_err());
        p.finish_row().unwrap();
        assert!(p.field("late:text").is_err());
    }
    #[test] fn readonly_handles_control_characters_as_data() {
        let mut p=ReadonlyPlan::new();
        p.field("text:text").unwrap();
        p.start_row(1).unwrap();
        p.value("<script>\"\\\n\u{0001}</script>").unwrap();
        p.finish_row().unwrap();
        let v=p.view_json().unwrap();
        assert!(v.contains("\\u0001"));
        assert!(v.contains("\\n"));
        assert!(v.contains("\\\""));
        assert!(!v.contains("\"\u{0001}\""));
    }
}
