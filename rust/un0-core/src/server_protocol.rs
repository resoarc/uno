//! Small, versioned, host-only stdin protocol for the Rust server evaluator.
 //! The UNØ program cannot access stdin, environment variables or filesystem;
 //! these resources are owned by this trusted CLI adapter.
use std::io::{self, Read};
use crate::{UnResult,Value,server::{ServerContext,ServerOutcome,execute_server_handler}};
const MAX_INPUT: u64=12*1024;
pub fn hex(bytes:&[u8])->String{
    const DIGITS:&[u8;16]=b"0123456789abcdef";
    let mut out=String::with_capacity(bytes.len()*2);
    for b in bytes {out.push(DIGITS[(b>>4) as usize] as char);out.push(DIGITS[(b&15) as usize] as char);}
    out
}
fn nibble(v:u8)->UnResult<u8>{
    match v {b'0'..=b'9'=>Ok(v-b'0'),b'a'..=b'f'=>Ok(v-b'a'+10),_=>Err("invalid protocol hex".into())}
}
pub fn unhex(raw:&str)->UnResult<String>{
    if raw.len()>4096||raw.len()%2!=0{return Err("invalid protocol field size".into());}
    let data=raw.as_bytes();
    let mut out=Vec::with_capacity(data.len()/2);
    for pair in data.chunks_exact(2) {out.push(nibble(pair[0])?*16+nibble(pair[1])?);}
    String::from_utf8(out).map_err(|_|"invalid protocol UTF-8".into())
}
pub fn decode(input:&str)->UnResult<ServerContext>{
    let mut lines=input.lines();
    if lines.next()!=Some("UN0REQ1"){return Err("invalid protocol version".into());}
    let method=lines.next().ok_or("missing method")?.to_owned();
    let query=unhex(lines.next().ok_or("missing query")?)?;
    let operation=unhex(lines.next().ok_or("missing operation")?)?;
    let actor=unhex(lines.next().ok_or("missing actor")?)?;
    let role=unhex(lines.next().ok_or("missing role")?)?;
    let count:usize=lines.next().ok_or("missing field count")?.parse().map_err(|_|"bad count")?;
    if count>6{return Err("too many fields".into());}
    let mut fields=Vec::with_capacity(count);
    for _ in 0..count{
        let line=lines.next().ok_or("truncated field")?;
        let mut parts=line.split('\t');
        let name=parts.next().ok_or("missing name")?.to_string();
        let tag=parts.next().ok_or("missing tag")?;
        let value=parts.next().ok_or("missing value")?;
        if parts.next().is_some(){return Err("too many field segments".into());}
        let typed=match tag{
            "t"=>Value::Text(unhex(value)?),
            "i"=>Value::Int(value.parse().map_err(|_|"bad integer")?),
            "b" if value=="true"=>Value::Bool(true),
            "b" if value=="false"=>Value::Bool(false),
            _=>return Err("invalid field type".into())
        };
        fields.push((name,typed));
    }
    if lines.next().is_some(){return Err("protocol trailing input".into());}
    Ok(ServerContext{method,query,operation,actor,role,fields})
}
fn field(v:&Value)->UnResult<(char,String)>{
    match v{
        Value::Text(x)=>Ok(('t',hex(x.as_bytes()))),
        Value::Int(x)=>Ok(('i',x.to_string())),
        Value::Bool(x)=>Ok(('b',x.to_string())),
        _=>Err("unsupported protocol value".into())
    }
}
pub fn encode(result:&ServerOutcome)->UnResult<String>{
    let mut lines=vec!["UN0RES1".to_owned(),hex(result.message.as_bytes()),result.fields.len().to_string()];
    for (name,value) in &result.fields{
        let (kind,raw)=field(value)?;
        lines.push(format!("{name}\t{kind}\t{raw}"));
    }
    Ok(lines.join("\n")+"\n")
}
pub fn handle_stdin(source:&str)->UnResult<String>{
    let mut input=String::new();
    io::stdin().take(MAX_INPUT+1).read_to_string(&mut input).map_err(|_|"cannot read protocol")?;
    if input.len()>MAX_INPUT as usize{return Err("request protocol too large".into());}
    let context=decode(&input)?;
    let outcome=execute_server_handler(source,&context)?;
    encode(&outcome)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn hex_and_codec_roundtrip(){
        assert_eq!(unhex(&hex("日本語".as_bytes())).unwrap(),"日本語");
        assert!(unhex("gg").is_err());
        let input="UN0REQ1\npost\n\n637265617465\n64656d6f\n656469746f72\n1\nname\tt\t626f78\n";
        let ctx=decode(input).unwrap();
        assert_eq!(ctx.operation,"create");
        assert_eq!(ctx.fields[0].1,Value::Text("box".into()));
        assert!(decode(&(input.to_owned()+"malicious\n")).is_err());
    }
}
