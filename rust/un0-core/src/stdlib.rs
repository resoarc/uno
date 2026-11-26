//! UNØ standard typed collections, initially preserving the legacy
//! tasklist and recordset surface syntax with exact parity.
//! This module performs no I/O or security-critical host operations.
use super::{err,utf16_len,Value,UnResult,
 MAX_LIST,MAX_LIST_ITEM_UTF16,MAX_RECORD_ID,MAX_RECORD_FIELDS,MAX_SAFE_INTEGER};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskRecord { pub title: String, pub note: String, pub done: bool }
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldKind { Text, Int, Bool }
impl FieldKind { pub fn as_str(&self) -> &'static str { match self { Self::Text=>"text",Self::Int=>"int",Self::Bool=>"bool" } } }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDef { pub name: String, pub kind: FieldKind }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenericRecord { pub id: u32, pub values: Vec<Value> }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSet { pub fields: Vec<FieldDef>, pub rows: Vec<GenericRecord>, pub next_id: u32 }
impl RecordSet {
    pub fn insert(&mut self, values: Vec<Value>) -> UnResult<()> {
        if values.len()!=self.fields.len() { return err("Record field count mismatch"); }
        if self.rows.len()>=MAX_LIST || self.next_id>MAX_RECORD_ID { return err("Record capacity or ID limit exceeded"); }
        for (def,value) in self.fields.iter().zip(&values) { validate_record_value(&def.kind,value)?; }
        let id=self.next_id;
        self.next_id+=1;
        self.rows.push(GenericRecord { id,values });
        Ok(())
    }
}
pub fn validate_record_value(kind:&FieldKind,value:&Value)->UnResult<()> {
    match (kind,value) {
        (FieldKind::Text,Value::Text(text)) if utf16_len(text)<=MAX_LIST_ITEM_UTF16 => Ok(()),
        (FieldKind::Int,Value::Int(n)) if (*n as i128).abs()<=MAX_SAFE_INTEGER => Ok(()),
        (FieldKind::Bool,Value::Bool(_)) => Ok(()),
        _=>err("Record field type or size mismatch"),
    }
}
pub fn raw_record_value(kind:&FieldKind,raw:&str)->UnResult<Value> {
    match kind {
        FieldKind::Text => {
            if utf16_len(raw)>MAX_LIST_ITEM_UTF16 { return err("Record text field exceeds 256 characters"); }
            Ok(Value::Text(raw.into()))
        },
        FieldKind::Bool => match raw { "true"=>Ok(Value::Bool(true)),"false"=>Ok(Value::Bool(false)),_=>err("Record bool field requires true or false") },
        FieldKind::Int => {
            if raw.is_empty() || raw.starts_with('+') || raw=="-0" || (raw.starts_with('0') && raw.len()>1) || raw.starts_with("-0") ||
                !raw.trim_start_matches('-').bytes().all(|c|c.is_ascii_digit()) {return err("Record integer field invalid");}
            let n: i128=raw.parse().map_err(|_|"Record integer field invalid")?;
            if n.abs()>MAX_SAFE_INTEGER {return err("Record integer field invalid");}
            Ok(Value::Int(n as i64))
        },
    }
}
pub fn valid_read_namespace(name:&str)->bool {
    let bytes=name.as_bytes();
    !bytes.is_empty() && bytes.len()<=32 && bytes[0].is_ascii_lowercase() &&
        bytes.iter().skip(1).all(|b|b.is_ascii_lowercase() || b.is_ascii_digit() || *b==b'_' || *b==b'-')
}
pub fn parse_record_schema(defs:&[String])->UnResult<RecordSet> {
    if defs.is_empty() || defs.len()>MAX_RECORD_FIELDS {return err("Record schema needs 1 to 6 fields");}
    let mut fields=Vec::new();
    for def in defs {
        let (name,kind)=def.split_once(':').ok_or("Invalid or duplicate record field")?;
        let valid=name.len()>0 && name.len()<=24 &&
            (name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0]==b'_') &&
            name.bytes().all(|c|c.is_ascii_alphanumeric() || c==b'_');
        if !valid || fields.iter().any(|f:&FieldDef|f.name==name) {
            return err("Invalid or duplicate record field");
        }
        let kind=match kind {"text"=>FieldKind::Text,"int"=>FieldKind::Int,"bool"=>FieldKind::Bool,_=>return err("Invalid or duplicate record field")};
        fields.push(FieldDef{name:name.into(),kind});
    }
    Ok(RecordSet{fields,rows:Vec::new(),next_id:1})
}

// Legacy syntax wrappers delegate task operations into the standard library.
pub fn checked_task_title(value:Value)->UnResult<String>{
    match value {
        Value::Text(text) if !text.is_empty() && utf16_len(&text)<=MAX_LIST_ITEM_UTF16 => Ok(text),
        _ => err("Task title required, at most 256 characters"),
    }
}
pub fn checked_task_note(value:Value)->UnResult<String>{
    match value {
        Value::Text(text) if utf16_len(&text)<=MAX_LIST_ITEM_UTF16 => Ok(text),
        _ => err("Task note must be text up to 256 characters"),
    }
}
pub fn append_task(items:&mut Vec<TaskRecord>,title:String,note:String)->UnResult<()>{
    if items.len()>=MAX_LIST{return err("Task limit exceeded");}
    items.push(TaskRecord{title,note,done:false});
    Ok(())
}
pub fn formatted_task(item:&TaskRecord)->String{
    format!("{} | {} | {}",item.title,item.note,item.done)
}
pub fn formatted_record(row:&GenericRecord)->String{
    std::iter::once(row.id.to_string())
        .chain(row.values.iter().map(Value::printed)).collect::<Vec<_>>().join(" | ")
}