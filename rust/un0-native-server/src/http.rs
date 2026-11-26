//! Loopback-only Rust HTTP server for UNØ. No JavaScript, Node or foreign DB.
//! This staging service relies on a trusted OS user and TLS reverse proxy
//! for future release. It must never bind a public interface in this build.
use crate::{app::{Application, Applications}, identity::Identity, registry::Root};
use std::{collections::BTreeMap, io::Read, sync::Mutex};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use un0_core::{FieldKind, Value, raw_record_value};

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}
fn get_header(request: &Request, name: &str) -> String {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_owned())
        .unwrap_or_default()
}
fn make_response(
    status: u16,
    body: String,
    kind: &str,
    headers: Vec<(&str, String)>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut response = Response::from_data(body.into_bytes()).with_status_code(StatusCode(status));
    let standard=[
        ("Content-Type",kind.to_owned()),
        ("Cache-Control","no-store, max-age=0".into()),
        ("X-Content-Type-Options","nosniff".into()),
        ("X-Frame-Options","DENY".into()),
        ("Referrer-Policy","no-referrer".into()),
        ("X-Robots-Tag","noindex,nofollow".into()),
        ("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; style-src 'none'; script-src 'none'".into())
    ];
    for (key, value) in standard.into_iter().chain(headers) {
        response.add_header(Header::from_bytes(key.as_bytes(), value.as_bytes()).unwrap());
    }
    response
}
fn html(status: u16, content: String) -> Response<std::io::Cursor<Vec<u8>>> {
    make_response(status, content, "text/html; charset=utf-8", vec![])
}
fn text(status: u16, content: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    make_response(status, content.into(), "text/plain; charset=utf-8", vec![])
}
fn redirect(location: &str, cookie: Option<String>) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut extra = vec![("Location", location.into())];
    if let Some(value) = cookie {
        extra.push(("Set-Cookie", value));
    }
    make_response(303, String::new(), "text/plain; charset=utf-8", extra)
}
fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title></head><body><main>{}</main></body></html>",
        escape(title),
        body
    )
}
fn login_page() -> String {
    page(
        "UNØ Rust Login",
        concat!(
            "<h1>UNØ MFA login</h1><form action=\"/auth/login\" method=\"POST\">",
            "<label>User <input name=\"user\" autocomplete=\"username\"></label>",
            "<label>Password <input type=\"password\" name=\"password\" autocomplete=\"current-password\"></label>",
            "<label>TOTP <input name=\"totp\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" maxlength=\"6\"></label>",
            "<button>Login</button></form>"
        ),
    )
}
fn cookie(request: &Request) -> String {
    let value = get_header(request, "Cookie");
    if value.len() > 2048 {
        return String::new();
    }
    let matches = value
        .split(';')
        .map(str::trim)
        .filter_map(|part| part.strip_prefix("un0sid="))
        .collect::<Vec<_>>();
    if matches.len() != 1
        || matches[0].len() != 64
        || !matches[0].bytes().all(|c| c.is_ascii_hexdigit())
    {
        return String::new();
    }
    matches[0].into()
}
fn valid_origin(req: &Request, origin: &str) -> bool {
    get_header(req, "Origin") == origin && get_header(req, "Content-Encoding").is_empty()
}
fn parse_url(req: &Request) -> Result<(String, BTreeMap<String, String>), String> {
    let raw = req.url();
    if raw.len() > 1024 || raw.contains('#') {
        return Err("invalid URL".into());
    }
    let (path, params) = raw.split_once('?').unwrap_or((raw, ""));
    if !path.starts_with('/') || path.contains("//") || path.contains('\\') {
        return Err("invalid path".into());
    }
    let values = parse_form(params, 1024)?;
    Ok((path.into(), values))
}
fn parse_form(text: &str, max: usize) -> Result<BTreeMap<String, String>, String> {
    if text.len() > max {
        return Err("oversized form".into());
    }
    let mut map = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(text.as_bytes()) {
        if key.len() > 64
            || value.len() > 512
            || key.chars().any(|c| c.is_control())
            || value.chars().any(|c| c.is_control())
            || map.contains_key(key.as_ref())
        {
            return Err("invalid form parameter".into());
        }
        map.insert(key.into_owned(), value.into_owned());
    }
    Ok(map)
}
fn body(req: &mut Request) -> Result<BTreeMap<String, String>, String> {
    if get_header(req, "Content-Type") != "application/x-www-form-urlencoded"
        || !get_header(req, "Transfer-Encoding").is_empty()
        || !get_header(req, "Content-Encoding").is_empty()
    {
        return Err("unsupported form content type".into());
    }
    let len = get_header(req, "Content-Length")
        .parse::<usize>()
        .map_err(|_| "missing length")?;
    if len == 0 || len > 4096 {
        return Err("invalid request size".into());
    }
    let mut raw = Vec::with_capacity(len);
    req.as_reader()
        .take(4097)
        .read_to_end(&mut raw)
        .map_err(|_| "form unreadable")?;
    if raw.len() != len {
        return Err("bad request length".into());
    }
    let content = std::str::from_utf8(&raw).map_err(|_| "bad utf8")?;
    parse_form(content, 4096)
}
fn bool_field(form: &BTreeMap<String, String>, field: &str) -> Result<Value, String> {
    match form.get(field).map(String::as_str) {
        None | Some("false") => Ok(Value::Bool(false)),
        Some("true") => Ok(Value::Bool(true)),
        _ => Err("invalid boolean".into()),
    }
}
fn render_app(
    apps:&Applications,
    app: &Application,
    identity: &Identity,
    actor: &str,
    role: &str,
    token: &str,
    query: &str,
    after:u32,
) -> Result<String, String> {
    let csrf = identity.csrf(token)?.ok_or("session expired")?;
    let catalog_pin=apps.catalog_ticket()?;
    let (rows,outcome,next)=apps.read_view_page(app,actor,role,query,after)?;
    if catalog_pin.is_some()&&apps.catalog_ticket()?!=catalog_pin{return Err("catalog changed while rendering".into());}
    let count = rows.len();
    let mut body = format!(
        "<h1>{}</h1><p>Tenant: {}</p><p>User: {} ({})</p><p>{}</p>",
        escape(&app.title),
        escape(identity.tenant()),
        escape(actor),
        escape(role),
        escape(&outcome.message)
    );
    if apps.table_mode(){
        body.push_str("<nav>");
        for table in apps.readable_tables(role){
            body.push_str(&format!("<a href=\"{}\">{}</a> ",escape(&table.route),escape(&table.title)));
        }
        body.push_str("</nav>");
    }
    body.push_str(&format!("<form method=\"POST\" action=\"/auth/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Logout</button></form>",escape(&csrf)));
    for (name,result) in &outcome.query_views{
        body.push_str(&format!("<section><h2>Query: {} ({})</h2><table><thead><tr><th>ID</th>",escape(name),result.rows.len()));
        for field in &result.fields{body.push_str(&format!("<th>{}</th>",escape(&field.name)));}
        body.push_str("</tr></thead><tbody>");
        for row in &result.rows{
            body.push_str(&format!("<tr><td>{}</td>",row.id));
            for value in &row.values{
                let text=match value{Value::Text(t)=>t.clone(),Value::Int(n)=>n.to_string(),Value::Bool(b)=>b.to_string(),_=>return Err("Invalid query display value".into())};
                body.push_str(&format!("<td>{}</td>",escape(&text)));
            }
            body.push_str("</tr>");
        }
        body.push_str("</tbody></table></section>");
    }
    let form = |operation: &str, id: u32, revision: u32, values: Vec<Value>| -> String {
        let mut s = format!(
            "<form method=\"POST\" action=\"{}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"op\" value=\"{}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><input type=\"hidden\" name=\"revision\" value=\"{}\">",
            escape(&app.route),
            escape(&csrf),
            operation,
            id,
            revision
        );
        if let Some(pin)=&catalog_pin{
            let request=hex::encode(rand::random::<[u8;32]>());
            s+=&format!("<input type=\"hidden\" name=\"catalog_ticket\" value=\"{}:{}\">",escape(pin),request);
        }
        if operation != "delete" {
            for (field, value) in app.fields.iter().zip(values) {
                let name = format!("field_{}", field.name);
                match value {
                    Value::Bool(v) => {
                        s += &format!(
                            "<label>{}<input type=\"checkbox\" name=\"{}\" value=\"true\" {}></label>",
                            escape(&field.name),
                            escape(&name),
                            if v { "checked" } else { "" }
                        );
                    }
                    Value::Int(n) => {
                        s += &format!(
                            "<label>{}<input type=\"number\" name=\"{}\" value=\"{}\"></label>",
                            escape(&field.name),
                            escape(&name),
                            n
                        );
                    }
                    Value::Text(t) => {
                        s += &format!(
                            "<label>{}<input name=\"{}\" maxlength=\"256\" value=\"{}\"></label>",
                            escape(&field.name),
                            escape(&name),
                            escape(&t)
                        );
                    }
                    _ => {}
                }
            }
        }
        s += &format!(
            "<button>{}</button></form>",
            match operation {
                "create" => "追加",
                "update" => "更新",
                _ => "削除",
            }
        );
        s
    };
    if app.authorized(role, "write") {
        body.push_str("<h2>新規登録</h2>");
        body += &form(
            "create",
            0,
            0,
            app.fields
                .iter()
                .map(|f| match f.kind {
                    FieldKind::Text => Value::Text(String::new()),
                    FieldKind::Int => Value::Int(0),
                    FieldKind::Bool => Value::Bool(false),
                })
                .collect(),
        );
    }
    body.push_str(&format!("<h2>保存件数: {count}</h2>"));
    for row in rows {
        if !query.is_empty() {
            let lower = query.to_lowercase();
            if !row
                .values
                .iter()
                .any(|v| matches!(v,Value::Text(t) if t.to_lowercase().contains(&lower)))
            {
                continue;
            }
        }
        body.push_str(&format!(
            "<section><h3>Record {} rev {}</h3>",
            row.id, row.revision
        ));
        if app.authorized(role, "write") {
            body += &form("update", row.id, row.revision, row.values.clone());
        } else {
            for (field, value) in app.fields.iter().zip(row.values.iter()) {
                body += &format!(
                    "<p>{}: {}</p>",
                    escape(&field.name),
                    escape(&match value {
                        Value::Text(t) => t.clone(),
                        Value::Int(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => String::new(),
                    })
                );
            }
        }
        if app.authorized(role, "delete") {
            body += &form("delete", row.id, row.revision, vec![]);
        }
        body.push_str("</section>");
    }
    if apps.paged_backend(){
        let url=|after:u32|{
            let mut p=form_urlencoded::Serializer::new(String::new());
            if !query.is_empty(){p.append_pair("q",query);}
            if after!=0{p.append_pair("after",&after.to_string());}
            format!("{}?{}",app.route,p.finish())
        };
        if after!=0{body.push_str(&format!("<p><a href=\"{}\">First page</a></p>",escape(&url(0))));}
        if let Some(n)=next{body.push_str(&format!("<p><a href=\"{}\">Next page</a></p>",escape(&url(n))));}
    }
    Ok(page(&app.title, &body))
}
fn handle(
    mut req: Request,
    root: &Root,
    tenant: &str,
    identity: &Identity,
    apps: &Applications,
    login_budget: &Mutex<(u64, u32)>,
    origin: &str,
) {
    let reply = (|| -> Result<Response<std::io::Cursor<Vec<u8>>>, String> {
        if get_header(&req, "Host") != origin.trim_start_matches("http://") {
            return Ok(text(404, "not_found"));
        }
        let (route, query) = parse_url(&req)?;
        // Disabled tenants are refused on every request, not only at startup.
        if !root.active(tenant)? {
            return Ok(text(503, "tenant_disabled"));
        }
        if req.method() == &Method::Get && route == "/health" {
            return Ok(text(200, "ok"));
        }
        if route == "/auth/login" {
            if req.method() == &Method::Get {
                return Ok(html(200, login_page()));
            }
            if req.method() != &Method::Post || !valid_origin(&req, origin) {
                return Ok(text(403, "denied"));
            }
            let fields = body(&mut req)?;
            if fields
                .keys()
                .any(|k| !["user", "password", "totp"].contains(&k.as_str()))
            {
                return Ok(text(400, "invalid_form"));
            }
            {
                use std::time::{SystemTime, UNIX_EPOCH};
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut budget = login_budget.lock().map_err(|_| "login limiter poisoned")?;
                if now.saturating_sub(budget.0) >= 60 {
                    *budget = (now, 0);
                }
                if budget.1 >= 20 {
                    return Ok(text(429, "rate_limited"));
                }
                budget.1 += 1;
            }
            let login = identity.login(
                fields.get("user").map(String::as_str).unwrap_or(""),
                fields.get("password").map(String::as_str).unwrap_or(""),
                fields.get("totp").map(String::as_str).unwrap_or(""),
            )?;
            if let Some(token) = login {
                let landing=if apps.table_mode(){
                    let Some((_,role))=identity.authenticate(&token)? else{return Ok(text(401,"auth_required"));};
                    let Some(path)=apps.landing_route(&role) else{
                        identity.logout(&token);
                        return Ok(text(403,"read_denied"));
                    };
                    path
                }else{apps.first_route()};
                return Ok(redirect(
                    landing,
                    Some(format!(
                        "un0sid={token}; HttpOnly; SameSite=Strict; Secure; Path=/"
                    )),
                ));
            }
            return Ok(text(401, "invalid_credentials"));
        }
        let token = cookie(&req);
        let Some((actor, role)) = identity.authenticate(&token)? else {
            return Ok(text(401, "auth_required"));
        };
        if route == "/auth/logout" {
            if req.method() != &Method::Post || !valid_origin(&req, origin) {
                return Ok(text(403, "denied"));
            }
            let data = body(&mut req)?;
            if data.len() != 1
                || !identity.verify_csrf(&token, data.get("csrf").map(String::as_str).unwrap_or(""))
            {
                return Ok(text(403, "csrf_denied"));
            }
            identity.logout(&token);
            return Ok(redirect(
                "/auth/login",
                Some("un0sid=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0".into()),
            ));
        }
        let Some(app)=apps.route(&route) else{return Ok(text(404,"not_found"));};
        if req.method() == &Method::Get {
            let _fence=if apps.table_mode(){Some(root.authorization_fence()?)}else{None};
            if apps.table_mode(){
                if !root.active(tenant)?{return Ok(text(503,"tenant_disabled"));}
                let Some((a,r))=identity.authenticate(&token)? else{return Ok(text(401,"auth_required"));};
                if a!=actor||r!=role{return Ok(text(403,"authorization_changed"));}
            }
            if !app.authorized(&role, "read") {
                return Ok(text(403, "read_denied"));
            }
            if query.keys().any(|k| k!="q"&&!(apps.paged_backend()&&k=="after")) {
                return Ok(text(400,"bad_query"));
            }
            let after=match query.get("after"){
                None=>0,
                Some(v)=>match v.parse::<u32>(){Ok(n) if n.to_string()==*v=>n,_=>return Ok(text(400,"bad_cursor"))},
            };
            let q = query.get("q").map(String::as_str).unwrap_or("");
            if q.encode_utf16().count() > 80 {
                return Ok(text(400, "query_too_long"));
            }
            return Ok(html(
                200,
                render_app(apps, app, identity, &actor, &role, &token, q,after)?,
            ));
        }
        if req.method() != &Method::Post || !valid_origin(&req, origin) || !query.is_empty() {
            return Ok(text(403, "denied"));
        }
        let fields = body(&mut req)?;
        if !identity.verify_csrf(&token, fields.get("csrf").map(String::as_str).unwrap_or("")) {
            return Ok(text(403, "csrf_denied"));
        }
        let op = fields.get("op").map(String::as_str).unwrap_or("");
        if !["create", "update", "delete"].contains(&op) {
            return Ok(text(400, "unknown_operation"));
        }
        if !app.authorized(&role, if op == "delete" { "delete" } else { "write" }) {
            return Ok(text(403, "write_denied"));
        }
        let id = fields
            .get("id")
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0);
        let revision = fields
            .get("revision")
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0);
        let mut allowed: Vec<String> = vec!["csrf".into(), "op".into(), "id".into(), "revision".into()];
        if apps.catalog_mode(){
            allowed.push("catalog_ticket".into());
            if fields.get("catalog_ticket").is_none_or(|s|s.len()>160||s.is_empty()){return Ok(text(400,"catalog_ticket_required"));}
        }
        if fields.keys().any(|k| {
            !allowed.contains(k) && !app.fields.iter().any(|f| k == &format!("field_{}", f.name))
        }) {
            return Ok(text(400, "unexpected_form_field"));
        }
        let values = app
            .fields
            .iter()
            .map(|f| {
                if op == "delete" {
                    return Ok(match f.kind {
                        FieldKind::Text => Value::Text(String::new()),
                        FieldKind::Int => Value::Int(0),
                        FieldKind::Bool => Value::Bool(false),
                    });
                }
                let key = format!("field_{}", f.name);
                match f.kind {
                    FieldKind::Bool => bool_field(&fields, &key),
                    _ => raw_record_value(&f.kind, fields.get(&key).ok_or("missing field")?),
                }
            })
            .collect::<Result<Vec<_>, String>>()?;
        // Parsing is outside the fence; check current authorization only after
        // acquiring the lock shared with CLI revocation and tenant disable.
        let _fence = root.authorization_fence()?;
        if !root.active(tenant)? {
            return Ok(text(503, "tenant_disabled"));
        }
        let Some((current_actor, current_role)) = identity.authenticate(&token)? else {
            return Ok(text(401, "auth_required"));
        };
        if current_actor != actor
            || current_role != role
            || !identity.verify_csrf(&token, fields.get("csrf").map(String::as_str).unwrap_or(""))
        {
            return Ok(text(403, "authorization_changed"));
        }
        if !app.authorized(
            &current_role,
            if op == "delete" { "delete" } else { "write" },
        ) {
            return Ok(text(403, "write_denied"));
        }
        match apps.change_ticket(app, &current_actor, &current_role, op, id, revision, values,fields.get("catalog_ticket").map(String::as_str)) {
            Ok(_) => Ok(redirect(&app.route, None)),
            Err(e) if e.starts_with("business_rule:") => Ok(text(422, "business_rule")),
            Err(e) if e.contains("stale revision") => Ok(text(409, "stale_revision")),
            Err(e) if e=="stale tenant catalog"||e=="tenant request ID conflict"=>Ok(text(409,"catalog_conflict")),
            Err(e) if e.starts_with("invalid tenant ticket")=>Ok(text(400,"bad_catalog_ticket")),
            Err(_) => Ok(text(503, "storage_error")),
        }
    })();
    let response = match reply {
        Ok(res) => res,
        Err(_) => text(503, "unavailable"),
    };
    let _ = req.respond(response);
}
pub fn serve(
    root: Root,
    tenant: String,
    identity: Identity,
    app: Applications,
    port: u16,
) -> Result<(), String> {
    if port == 0 {
        return Err("explicit loopback port required".into());
    }
    let origin = format!("http://127.0.0.1:{port}");
    let server = Server::http(format!("127.0.0.1:{port}"))
        .map_err(|e| format!("Rust HTTP server bind: {e}"))?;
    let limiter = Mutex::new((0u64, 0u32));
    println!(
        "UN0_NATIVE_SERVER_READY {origin} tenant={tenant} route={}",
        app.first_route()
    );
    for request in server.incoming_requests() {
        handle(request, &root, &tenant, &identity, &app, &limiter, &origin);
    }
    Ok(())
}

#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) fn lab_http_probe(root:&Root,tenant:&str,identity:&Identity,apps:&Applications)->Result<(),String>{
    use std::{io::Write,net::{TcpStream,SocketAddr},time::{Duration,SystemTime,UNIX_EPOCH}};
    let password="synthetic-http-fixture-password";
    let secret=identity.enroll("httpowner",password,"owner")?;
    let raw=data_encoding::BASE32_NOPAD.decode(secret.as_bytes()).map_err(|_|"fixture TOTP")?;
    let viewer_secret=identity.enroll("httpviewer",password,"viewer")?;
    let viewer_raw=data_encoding::BASE32_NOPAD.decode(viewer_secret.as_bytes()).map_err(|_|"fixture TOTP")?;
    let server=Server::http("127.0.0.1:0").map_err(|_|"fixture bind")?;
    let addr:SocketAddr=server.server_addr().to_ip().ok_or("fixture address")?;
    let origin=format!("http://{addr}");
    let budget=Mutex::new((0u64,0u32));
    // Each request is really serialized over a loopback TCP connection and
    // parsed by tiny_http, then dispatched by the actual production handler.
    let request=|method:&str,path:&str,session:&str,body:&str,correct_origin:bool|->Result<(u16,String,String),String>{
        let origin_header=if correct_origin{origin.as_str()}else{"http://invalid.example"};
        let wire=format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nOrigin: {origin_header}\r\nCookie: {session}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        std::thread::scope(|scope|{
            let client=scope.spawn(move||->Result<Vec<u8>,String>{
                let mut stream=TcpStream::connect_timeout(&addr,Duration::from_secs(5)).map_err(|_|"fixture connect")?;
                stream.set_read_timeout(Some(Duration::from_secs(90))).map_err(|_|"fixture read timeout")?;
                stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|_|"fixture write timeout")?;
                stream.write_all(wire.as_bytes()).map_err(|_|"fixture request write")?;
                let mut raw=Vec::new();
                stream.take(1024*1024).read_to_end(&mut raw).map_err(|_|"fixture response read")?;
                Ok(raw)
            });
            let req=server.recv_timeout(Duration::from_secs(10)).map_err(|_|"fixture server receive")?.ok_or("fixture request timeout")?;
            handle(req,root,tenant,identity,apps,&budget,&origin);
            let response=client.join().map_err(|_|"fixture client panic")??;
            fixture_http_response(&response)
        })
    };
    let login=|name:&str,secret:&[u8]|->Result<String,String>{
        let step=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"fixture clock")?.as_secs()/30;
        let otp=crate::identity::code(secret,step);
        let body=format!("user={name}&password={password}&totp={otp}");
        let (status,headers,_)=request("POST","/auth/login","",&body,true)?;
        if status!=303{return Err(format!("fixture login status {status}"));}
        let cookie=headers.lines().find_map(|l|l.split_once(':').filter(|(k,_)|k.eq_ignore_ascii_case("Set-Cookie")).map(|(_,v)|v.trim())).ok_or("fixture cookie")?;
        if !cookie.contains("HttpOnly")||!cookie.contains("SameSite=Strict")||!cookie.contains("Secure"){return Err("fixture cookie flags".into());}
        Ok(cookie.split(';').next().ok_or("fixture cookie value")?.into())
    };
    let csrf=|html:&str|->Result<String,String>{
        let (_,tail)=html.split_once("name=\"csrf\" value=\"").ok_or("fixture CSRF field")?;
        let (proof,_)=tail.split_once('"').ok_or("fixture CSRF value")?;
        if proof.len()!=64{return Err("fixture CSRF length".into());}Ok(proof.into())
    };
    assert_eq!(request("GET","/inventory","","",true)?.0,401);
    let owner=login("httpowner",&raw)?;
    let viewer=login("httpviewer",&viewer_raw)?;
    let (status,_,page)=request("GET","/inventory",&owner,"",true)?;
    assert_eq!(status,200);
    let mut proof=csrf(&page)?;

    if apps.catalog_mode(){
        let ticket=|html:&str|->Result<String,String>{
            let(_,tail)=html.split_once("name=\"catalog_ticket\" value=\"").ok_or("fixture catalog ticket")?;
            Ok(tail.split_once('"').ok_or("fixture catalog ticket value")?.0.into())
        };
        let form=|p:&str,t:&str,op:&str,id:u32,rev:u32,quantity:i32|format!("csrf={p}&catalog_ticket={t}&op={op}&id={id}&revision={rev}&field_quantity={quantity}");
        let first=ticket(&page)?;
        let data=form(&proof,&first,"create",0,0,11);
        let before=apps.catalog_ticket()?;
        assert_eq!(request("POST","/inventory",&owner,&data,false)?.0,403);
        assert_eq!(request("POST","/inventory",&owner,&form("bad",&first,"create",0,0,11),true)?.0,403);
        assert_eq!(request("POST","/inventory",&owner,&format!("csrf={proof}&op=create&id=0&revision=0&field_quantity=11"),true)?.0,400);
        let(_,_,vp)=request("GET","/inventory",&viewer,"",true)?;
        assert_eq!(request("POST","/inventory",&viewer,&form(&csrf(&vp)?,&first,"create",0,0,11),true)?.0,403);
        assert_eq!(apps.catalog_ticket()?,before);
        assert_eq!(request("POST","/inventory",&owner,&data,true)?.0,303);
        let committed=apps.catalog_ticket()?;
        assert_ne!(committed,before);
        assert_eq!(request("POST","/inventory",&owner,&data,true)?.0,303);
        assert_eq!(apps.catalog_ticket()?,committed);
        assert_eq!(request("POST","/inventory",&owner,&form(&proof,&first,"create",0,0,12),true)?.0,409);
        let app=apps.route("/inventory").ok_or("fixture inventory")?;
        let (rows,_)=apps.read_view(app,"httpowner","owner","")?;
        assert_eq!(rows.len(),2);
        let id=rows.iter().find(|r|r.values==vec![Value::Int(11)]).ok_or("catalog fixture create")?.id;
        let (status,_,page)=request("GET","/inventory",&owner,"",true)?;assert_eq!(status,200);
        let update_ticket=ticket(&page)?;
        assert_eq!(request("POST","/inventory",&owner,&form(&proof,&update_ticket,"update",id,1,12),true)?.0,403);
        proof=csrf(&page)?;
        assert_eq!(request("POST","/inventory",&owner,&form(&proof,&update_ticket,"update",id,1,12),true)?.0,303);
        let changed=apps.catalog_ticket()?;
        assert_eq!(request("POST","/inventory",&owner,&form(&proof,&first,"create",0,0,11),true)?.0,303);
        assert_eq!(apps.catalog_ticket()?,changed);
        let(status,_,page)=request("GET","/inventory",&owner,"",true)?;assert_eq!(status,200);
        proof=csrf(&page)?;
        assert_eq!(request("POST","/inventory",&owner,&form(&proof,&ticket(&page)?,"delete",id,2,0),true)?.0,303);
        let (rows,_)=apps.read_view(app,"httpowner","owner","")?;assert_eq!(rows.len(),1);
        let orders=apps.route("/orders").ok_or("fixture orders")?;
        assert_eq!(apps.read_view(orders,"httpowner","owner","")?.0.len(),4);
        assert_eq!(request("POST","/auth/logout",&owner,&format!("csrf={proof}"),true)?.0,303);
        assert_eq!(request("GET","/inventory",&owner,"",true)?.0,401);
        println!("D0S_TENANT_HTTP_REQUEST_REPLAY_CRUD_PASS");
        return Ok(());
    }
    let form=|p:&str,op:&str,id:u32,rev:u32,stock:i32|format!("csrf={p}&op={op}&id={id}&revision={rev}&field_name=HTTPFixture&field_stock={stock}&field_unit_price=300&field_amount=0&field_locked=false&field_enabled=true");
    assert_eq!(request("POST","/inventory",&owner,&form("bad","create",0,0,2),true)?.0,403);
    assert_eq!(request("POST","/inventory",&owner,&form(&proof,"create",0,0,2),false)?.0,403);
    let (_,_,page)=request("GET","/inventory",&viewer,"",true)?;
    let vp=csrf(&page)?;
    assert_eq!(request("POST","/inventory",&viewer,&form(&vp,"create",0,0,2),true)?.0,403);
    assert_eq!(request("POST","/inventory",&owner,&form(&proof,"create",0,0,-1),true)?.0,422);
    assert_eq!(request("POST","/inventory",&owner,&form(&proof,"create",0,0,2),true)?.0,303);
    let app=apps.route("/inventory").ok_or("fixture route")?;
    let (rows,_)=apps.read_view(app,"httpowner","owner","")?;
    let row=rows.iter().find(|r|r.values.first()==Some(&Value::Text("HTTPFixture".into()))).ok_or("fixture row absent")?;
    let id=row.id;
    assert_eq!(row.revision,1);
    let (status,_,page)=request("GET","/inventory",&owner,"",true)?;
    assert_eq!(status,200);assert!(page.contains("HTTPFixture"));assert!(page.contains("Query: matched (1)"));proof=csrf(&page)?;
    assert_eq!(request("POST","/inventory",&owner,&form(&proof,"update",id,1,5),true)?.0,303);
    assert_eq!(request("POST","/inventory",&owner,&form(&proof,"update",id,1,6),true)?.0,409);
    let (rows,_)=apps.read_view(app,"httpowner","owner","")?;
    let row=rows.iter().find(|r|r.id==id).ok_or("fixture updated row absent")?;
    assert_eq!(row.revision,2);assert_eq!(row.values[3],Value::Int(1500));
    assert_eq!(request("POST","/inventory",&owner,&form(&proof,"delete",id,2,0),true)?.0,303);
    let(status,_,page)=request("GET","/inventory",&owner,"",true)?;
    assert_eq!(status,200);assert!(!page.contains("HTTPFixture"));assert!(page.contains("Query: matched (0)"));proof=csrf(&page)?;
    assert_eq!(request("POST","/auth/logout",&owner,&format!("csrf={proof}"),true)?.0,303);
    assert_eq!(request("GET","/inventory",&owner,"",true)?.0,401);
    println!("D0S_RUNTIME_HTTP_LOGIN_CSRF_CRUD_LOGOUT_PASS");
    Ok(())
}

#[cfg(all(test,feature="d0s-v4-lab"))]
fn fixture_http_response(raw:&[u8])->Result<(u16,String,String),String>{
    let sep=raw.windows(4).position(|w|w==b"\r\n\r\n").ok_or("fixture response header")?;
    let head=std::str::from_utf8(&raw[..sep]).map_err(|_|"fixture header utf8")?;
    let status=head.split_whitespace().nth(1).ok_or("fixture response status")?.parse::<u16>().map_err(|_|"fixture response status")?;
    let mut body=&raw[sep+4..];
    let mut decoded=Vec::new();
    let header=|name:&str|head.lines().find_map(|l|l.split_once(':').filter(|(k,_)|k.eq_ignore_ascii_case(name)).map(|(_,v)|v.trim()));
    if let Some(te)=header("Transfer-Encoding"){
        if !te.eq_ignore_ascii_case("chunked")||header("Content-Length").is_some(){return Err("fixture transfer encoding".into());}
        loop{
            let end=body.windows(2).position(|w|w==b"\r\n").ok_or("fixture chunk header")?;
            let size=std::str::from_utf8(&body[..end]).map_err(|_|"fixture chunk header")?;
            let n=usize::from_str_radix(size,16).map_err(|_|"fixture chunk length")?;
            body=&body[end+2..];
            if n==0{
                if body!=b"\r\n"{return Err("fixture unexpected chunk trailer".into());}
                break;
            }
            if n>body.len().saturating_sub(2)||&body[n..n+2]!=b"\r\n"||decoded.len().saturating_add(n)>1024*1024{
                return Err("fixture chunk framing".into());
            }
            decoded.extend_from_slice(&body[..n]);body=&body[n+2..];
        }
    }else{
        if let Some(n)=header("Content-Length"){
            if n.parse::<usize>().map_err(|_|"fixture content length")?!=body.len(){return Err("fixture body length mismatch".into());}
        }
        decoded.extend_from_slice(body);
    }
    let body=String::from_utf8(decoded).map_err(|e|format!("fixture body utf8 at {}",e.utf8_error().valid_up_to()))?;
    Ok((status,head.into(),body))
}
#[cfg(all(test,feature="d0s-v4-lab"))]
#[test]
fn fixture_chunked_utf8_split(){
    let mut raw=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n".to_vec();
    raw.push(0xe6);raw.extend_from_slice(b"\r\n2\r\n");raw.extend_from_slice(&[0x97,0xa5]);raw.extend_from_slice(b"\r\n0\r\n\r\n");
    assert_eq!(fixture_http_response(&raw).unwrap().2,"\u{65e5}");
    raw.pop();assert!(fixture_http_response(&raw).is_err());
}
