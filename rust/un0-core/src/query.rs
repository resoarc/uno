//! Bounded read-only queries and integer aggregation over authorized snapshots.
use crate::{err,FieldDef,FieldKind,RecordSet,UnResult,Value,MAX_SAFE_INTEGER};
use std::cmp::Ordering;
#[derive(Clone,Debug)]
pub enum Predicate{
    Compare(String,String,Value),
    And(Box<Predicate>,Box<Predicate>),
    Or(Box<Predicate>,Box<Predicate>),
}
#[derive(Clone,Debug)]
pub struct Join {
    pub table:String,
    pub left_key:String,
    pub right_key:String,
}
#[derive(Clone,Debug)]
pub struct Query {
    pub table:String,
    pub join:Option<Join>,
    pub filter:Option<Predicate>,
    pub order:Option<(String,bool)>,
}
fn field_index(fields:&[FieldDef],name:&str)->UnResult<usize>{
    fields.iter().position(|f|f.name==name).ok_or("Unknown query field".into())
}
fn compare(a:&Value,b:&Value)->UnResult<Ordering>{
    match (a,b){
        (Value::Int(a),Value::Int(b))=>Ok(a.cmp(b)),
        (Value::Text(a),Value::Text(b))=>Ok(a.encode_utf16().cmp(b.encode_utf16())),
        (Value::Bool(a),Value::Bool(b))=>Ok(a.cmp(b)),
        _=>err("Query field type mismatch"),
    }
}
impl Predicate{
    fn validate(&self,fields:&[FieldDef],depth:usize,remaining:&mut usize)->UnResult<()>{
        if depth>8{return err("Query predicate depth exceeded");}
        match self{
            Self::Compare(name,op,value)=>{
                if *remaining==0{return err("Query comparison quota exceeded");}
                *remaining-=1;
                let f=&fields[field_index(fields,name)?];
                let valid=match (&f.kind,value){
                    (FieldKind::Int,Value::Int(n))=>(*n as i128).abs()<=MAX_SAFE_INTEGER,
                    (FieldKind::Text,Value::Text(t))=>t.encode_utf16().count()<=256&&!t.chars().any(|c|c.is_control()),
                    (FieldKind::Bool,Value::Bool(_))=>matches!(op.as_str(),"=="|"="|"!="),
                    _=>false,
                };
                if !valid||!matches!(op.as_str(),"="|"=="|"!="|"<"|"<="|">"|">="){return err("Invalid query comparison");}
            }
            Self::And(a,b)|Self::Or(a,b)=>{
                a.validate(fields,depth+1,remaining)?;
                b.validate(fields,depth+1,remaining)?;
            }
        }
        Ok(())
    }
    fn matches(&self,fields:&[FieldDef],row:&crate::GenericRecord)->UnResult<bool>{
        match self{
            Self::And(a,b)=>Ok(a.matches(fields,row)?&&b.matches(fields,row)?),
            Self::Or(a,b)=>Ok(a.matches(fields,row)?||b.matches(fields,row)?),
            Self::Compare(field,op,value)=>{
                let i=field_index(fields,field)?;
                let c=compare(row.values.get(i).ok_or("Invalid query row")?,value)?;
                match op.as_str(){
                    "="|"=="=>Ok(c==Ordering::Equal),"!="=>Ok(c!=Ordering::Equal),
                    "<"=>Ok(c==Ordering::Less),"<="=>Ok(c!=Ordering::Greater),
                    ">"=>Ok(c==Ordering::Greater),">="=>Ok(c!=Ordering::Less),
                    _=>err("Invalid query comparison"),
                }
            }
        }
    }
}
impl Query {
    pub fn validate(&self,table:&str,fields:&[FieldDef])->UnResult<()>{
        if self.table!=table{return err("Query target must be current table");}
        if let Some(filter)=&self.filter{filter.validate(fields,0,&mut 8)?;}
        if let Some((name,_))=&self.order{field_index(fields,name)?;}
        Ok(())
    }
    pub fn dependencies(&self)->impl Iterator<Item=&str>{
        std::iter::once(self.table.as_str()).chain(self.join.iter().map(|j|j.table.as_str()))
    }
    fn joined_fields(&self,left:&[FieldDef],right:&[FieldDef])->UnResult<Vec<FieldDef>>{
        let j=self.join.as_ref().ok_or("Missing JOIN")?;
        if self.table==j.table{return err("Self JOIN denied");}
        if left.is_empty()||right.is_empty()||left.len()>6||right.len()>6{return err("JOIN schema quota");}
        let l=field_index(left,&j.left_key)?;
        let r=field_index(right,&j.right_key)?;
        if left[l].kind!=right[r].kind{return err("JOIN key type mismatch");}
        Ok(left.iter().map(|f|FieldDef{name:format!("left_{}",f.name),kind:f.kind.clone()})
            .chain(right.iter().map(|f|FieldDef{name:format!("right_{}",f.name),kind:f.kind.clone()})).collect())
    }
    pub fn result_fields(&self,catalog:&std::collections::BTreeMap<String,Vec<FieldDef>>)->UnResult<Vec<FieldDef>>{
        let left=catalog.get(&self.table).ok_or("Query target not authorized or unknown")?;
        let fields=if let Some(j)=&self.join{
            self.joined_fields(left,catalog.get(&j.table).ok_or("JOIN target not authorized or unknown")?)?
        }else{left.clone()};
        self.validate(&self.table,&fields)?;
        Ok(fields)
    }

    /// Native V4-only bounded equijoin over two complete, authorized snapshots.
    /// Legacy VM quotas and capabilities are unchanged.
    pub fn execute_native_join(&self,left:&RecordSet,right:&RecordSet)->UnResult<RecordSet>{
        use std::collections::BTreeMap;
        #[derive(PartialEq,Eq,PartialOrd,Ord)]
        enum Key{Int(i64),Text(String),Bool(bool)}
        fn key(v:&Value,kind:&FieldKind)->UnResult<Key>{
            match(kind,v){
                (FieldKind::Int,Value::Int(n))=>Ok(Key::Int(*n)),
                (FieldKind::Text,Value::Text(s))=>Ok(Key::Text(s.clone())),
                (FieldKind::Bool,Value::Bool(b))=>Ok(Key::Bool(*b)),
                _=>err("JOIN key type mismatch"),
            }
        }
        if left.rows.len()>4096||right.rows.len()>4096{return err("native JOIN input budget");}
        let j=self.join.as_ref().ok_or("native JOIN required")?;
        let fields=self.joined_fields(&left.fields,&right.fields)?;
        self.validate(&self.table,&fields)?;
        let li=field_index(&left.fields,&j.left_key)?;
        let ri=field_index(&right.fields,&j.right_key)?;
        let kind=&left.fields[li].kind;
        let mut map=BTreeMap::<Key,Vec<&crate::GenericRecord>>::new();
        let mut rs=right.rows.iter().collect::<Vec<_>>();rs.sort_by_key(|r|r.id);
        for r in rs{
            if r.values.len()!=right.fields.len(){return err("invalid JOIN right row");}
            map.entry(key(&r.values[ri],kind)?).or_default().push(r);
        }
        let mut ls=left.rows.iter().collect::<Vec<_>>();ls.sort_by_key(|r|r.id);
        let mut rows=Vec::new();
        let mut work=0usize;
        for a in ls{
            if a.values.len()!=left.fields.len(){return err("invalid JOIN left row");}
            if let Some(matches)=map.get(&key(&a.values[li],kind)?){
                for b in matches{
                    work+=1;if work>100_000{return err("native JOIN work budget");}
                    let row=crate::GenericRecord{id:rows.len() as u32+1,values:a.values.iter().chain(b.values.iter()).cloned().collect()};
                    if let Some(f)=&self.filter{if !f.matches(&fields,&row)?{continue;}}
                    if rows.len()>=100{return err("native JOIN result exceeds 100 rows");}
                    rows.push(row);
                }
            }
        }
        if let Some((name,desc))=&self.order{
            let i=field_index(&fields,name)?;
            for row in &rows{key(&row.values[i],&fields[i].kind)?;}
            rows.sort_by(|a,b|{
                let c=compare(&a.values[i],&b.values[i]).expect("validated native JOIN keys");
                (if *desc{c.reverse()}else{c}).then_with(||a.id.cmp(&b.id))
            });
        }
        Ok(RecordSet{fields,rows,next_id:0})
    }

    /// Index-assisted native JOIN. The caller supplies exact, complete equality
    /// lookups from a verified right snapshot; the evaluator checks each match.
    pub fn execute_native_index_join<F>(&self,left:&RecordSet,right_fields:&[FieldDef],mut lookup:F)->UnResult<RecordSet>
    where F:FnMut(&Value)->UnResult<Vec<crate::GenericRecord>>{
        if left.rows.len()>4096{return err("native JOIN input budget");}
        let j=self.join.as_ref().ok_or("native JOIN required")?;
        let fields=self.joined_fields(&left.fields,right_fields)?;
        self.validate(&self.table,&fields)?;
        let li=field_index(&left.fields,&j.left_key)?;
        let ri=field_index(right_fields,&j.right_key)?;
        let mut ls=left.rows.iter().collect::<Vec<_>>();ls.sort_by_key(|r|r.id);
        let mut rows=Vec::new();
        let mut work=0usize;
        for a in ls{
            if a.values.len()!=left.fields.len(){return err("invalid JOIN left row");}
            let key=&a.values[li];
            let mut matches=lookup(key)?;
            if matches.len()>4096{return err("native JOIN match budget");}
            matches.sort_by_key(|r|r.id);
            let mut last=None;
            for b in matches{
                work+=1;if work>100_000{return err("native JOIN work budget");}
                if last.is_some_and(|id|id>=b.id)||b.values.len()!=right_fields.len()||
                    compare(key,&b.values[ri])?!=Ordering::Equal{return err("invalid indexed JOIN match");}
                last=Some(b.id);
                let row=crate::GenericRecord{id:rows.len() as u32+1,values:a.values.iter().chain(b.values.iter()).cloned().collect()};
                if let Some(f)=&self.filter{if !f.matches(&fields,&row)?{continue;}}
                if rows.len()>=100{return err("native JOIN result exceeds 100 rows");}
                rows.push(row);
            }
        }
        if let Some((name,desc))=&self.order{
            let i=field_index(&fields,name)?;
            for row in &rows{compare(&row.values[i],&row.values[i])?;}
            rows.sort_by(|a,b|{
                let c=compare(&a.values[i],&b.values[i]).expect("validated indexed JOIN keys");
                (if *desc{c.reverse()}else{c}).then_with(||a.id.cmp(&b.id))
            });
        }
        Ok(RecordSet{fields,rows,next_id:0})
    }
    pub(crate) fn execute(&self,source:&RecordSet,right:Option<&RecordSet>)->UnResult<RecordSet>{
        if source.rows.len()>32{return err("Query row quota");}
        let mut result=if let Some(j)=&self.join{
            let right=right.ok_or("JOIN capability denied")?;
            if right.rows.len()>32{return err("JOIN input row quota");}
            let fields=self.joined_fields(&source.fields,&right.fields)?;
            self.validate(&self.table,&fields)?;
            let l=field_index(&source.fields,&j.left_key)?;
            let r=field_index(&right.fields,&j.right_key)?;
            let mut left_rows=source.rows.iter().collect::<Vec<_>>();
            let mut right_rows=right.rows.iter().collect::<Vec<_>>();
            left_rows.sort_by_key(|row|row.id);
            right_rows.sort_by_key(|row|row.id);
            let mut rows=Vec::new();
            for a in left_rows{
                for b in &right_rows{
                    if compare(a.values.get(l).ok_or("Invalid JOIN row")?,b.values.get(r).ok_or("Invalid JOIN row")?)?!=Ordering::Equal{continue;}
                    if rows.len()>=32{return err("JOIN result row quota exceeded");}
                    let values=a.values.iter().chain(b.values.iter()).cloned().collect();
                    rows.push(crate::GenericRecord{id:rows.len() as u32+1,values});
                }
            }
            RecordSet{fields,rows,next_id:0}
        }else{
            if right.is_some(){return err("Unexpected JOIN capability");}
            self.validate(&self.table,&source.fields)?;
            source.clone()
        };
        if let Some(filter)=&self.filter{
            let mut rows=Vec::new();
            for row in result.rows{
                if filter.matches(&result.fields,&row)?{rows.push(row);}
            }
            result.rows=rows;
        }
        if let Some((name,desc))=&self.order{
            let i=field_index(&result.fields,name)?;
            for row in &result.rows{
                let key=row.values.get(i).ok_or("Invalid query row")?;
                match (&result.fields[i].kind,key){
                    (FieldKind::Int,Value::Int(_))|(FieldKind::Text,Value::Text(_))|(FieldKind::Bool,Value::Bool(_))=>{},
                    _=>return err("Query field type mismatch"),
                }
            }
            result.rows.sort_by(|a,b|{
                let c=compare(&a.values[i],&b.values[i]).expect("validated query keys");
                (if *desc{c.reverse()}else{c}).then_with(||a.id.cmp(&b.id))
            });
        }
        Ok(result)
    }
}
pub(crate) fn aggregate(op:&str,source:&RecordSet,field:&str)->UnResult<Value>{
    let i=field_index(&source.fields,field)?;
    if source.fields[i].kind!=FieldKind::Int||source.rows.len()>32{return err("Aggregate requires bounded integer field");}
    let mut sum=0i128;
    let mut min=None::<i64>;
    let mut max=None::<i64>;
    for row in &source.rows{
        let Some(Value::Int(n))=row.values.get(i) else{return err("Aggregate field type mismatch");};
        if (*n as i128).abs()>MAX_SAFE_INTEGER{return err("Aggregate input out of range");}
        sum+=*n as i128;
        min=Some(min.map_or(*n,|v|v.min(*n)));
        max=Some(max.map_or(*n,|v|v.max(*n)));
    }
    let result=match op{
        "sum"=>sum,
        "min"=>min.ok_or("Aggregate requires nonempty result")? as i128,
        "max"=>max.ok_or("Aggregate requires nonempty result")? as i128,
        "avg" if !source.rows.is_empty()=>sum/source.rows.len() as i128,
        "avg"=>return err("Aggregate requires nonempty result"),
        _=>return err("Unknown aggregate"),
    };
    if result.abs()>MAX_SAFE_INTEGER{return err("Aggregate integer overflow");}
    Ok(Value::Int(result as i64))
}
#[cfg(test)]
mod tests{
    use super::*;
    fn records(numbers:&[i64])->RecordSet{
        RecordSet{fields:vec![FieldDef{name:"n".into(),kind:FieldKind::Int}],rows:numbers.iter().enumerate().map(|(i,n)|crate::GenericRecord{id:i as u32+1,values:vec![Value::Int(*n)]}).collect(),next_id:0}
    }
    #[test]fn inner_join_types_cardinality_and_stable_order(){
        use std::collections::BTreeMap;
        let left=records(&[2,1,3]);
        let right=records(&[2,2,1]);
        let mut q=Query{table:"a".into(),join:Some(Join{table:"b".into(),left_key:"n".into(),right_key:"n".into()}),filter:None,order:None};
        let catalog=BTreeMap::from([("a".into(),left.fields.clone()),("b".into(),right.fields.clone())]);
        let fields=q.result_fields(&catalog).unwrap();
        assert_eq!(fields.iter().map(|f|f.name.as_str()).collect::<Vec<_>>(),vec!["left_n","right_n"]);
        let out=q.execute(&left,Some(&right)).unwrap();
        assert_eq!(out.rows.iter().map(|r|r.values.clone()).collect::<Vec<_>>(),vec![vec![Value::Int(2);2],vec![Value::Int(2);2],vec![Value::Int(1);2]]);
        assert_eq!(aggregate("sum",&out,"right_n").unwrap(),Value::Int(5));
        q.filter=Some(Predicate::Compare("right_n".into(),">".into(),Value::Int(1)));
        q.order=Some(("left_n".into(),true));
        assert_eq!(q.execute(&left,Some(&right)).unwrap().rows.len(),2);
        assert!(q.execute(&left,None).is_err());
        assert!(q.result_fields(&BTreeMap::from([("a".into(),left.fields.clone())])).is_err());
        let mut wrong=right.clone();wrong.fields[0].kind=FieldKind::Text;
        assert!(q.execute(&left,Some(&wrong)).is_err());
        q.join.as_mut().unwrap().table="a".into();
        assert!(q.execute(&left,Some(&right)).is_err());
        q.join.as_mut().unwrap().table="b".into();
        q.filter=None;q.order=None;
        assert_eq!(q.execute(&records(&[1;8]),Some(&records(&[1;4]))).unwrap().rows.len(),32);
        assert!(q.execute(&records(&[1;11]),Some(&records(&[1;3]))).is_err());
        assert!(q.execute(&records(&[1;33]),Some(&right)).is_err());
        assert!(q.execute(&left,Some(&records(&[1;33]))).is_err());
        assert_eq!(q.execute(&left,Some(&records(&[]))).unwrap().rows.len(),0);
    }

    #[test]fn native_join_above_32_preserves_exact_results_and_caps(){
        let left=records(&(0..150).collect::<Vec<i64>>());
        let right=records(&[5,5,90,149]);
        let mut q=Query{table:"a".into(),join:Some(Join{table:"b".into(),left_key:"n".into(),right_key:"n".into()}),filter:None,order:None};
        assert_eq!(q.execute_native_join(&left,&right).unwrap().rows.len(),4);
        q.filter=Some(Predicate::Compare("left_n".into(),">=".into(),Value::Int(90)));
        assert_eq!(q.execute_native_join(&left,&right).unwrap().rows.len(),2);
        q.filter=None;
        assert!(q.execute_native_join(&records(&[1;101]),&records(&[1])).is_err());
        assert!(q.execute_native_join(&records(&[1;4097]),&right).is_err());
        assert!(q.execute(&left,Some(&right)).is_err());
    }

    #[test]fn native_index_join_matches_reference(){
        let left=records(&[2,1,2,5]);
        let right=records(&[2,2,1,6]);
        let q=Query{table:"a".into(),join:Some(Join{table:"b".into(),left_key:"n".into(),right_key:"n".into()}),filter:None,order:Some(("right_n".into(),true))};
        let expected=q.execute_native_join(&left,&right).unwrap();
        let got=q.execute_native_index_join(&left,&right.fields,|key|Ok(right.rows.iter().filter(|r|&r.values[0]==key).cloned().collect())).unwrap();
        assert_eq!(got.rows.iter().map(|r|(&r.id,&r.values)).collect::<Vec<_>>(),expected.rows.iter().map(|r|(&r.id,&r.values)).collect::<Vec<_>>());
        assert!(q.execute_native_index_join(&left,&right.fields,|_|Ok(right.rows.clone())).is_err());
    }
    #[test]fn aggregate_boundaries(){
        let empty=records(&[]);
        assert_eq!(aggregate("sum",&empty,"n").unwrap(),Value::Int(0));
        for op in ["min","max","avg"]{assert!(aggregate(op,&empty,"n").is_err());}
        let negatives=records(&[-2,-3]);
        assert_eq!(aggregate("avg",&negatives,"n").unwrap(),Value::Int(-2));
        assert_eq!(aggregate("min",&negatives,"n").unwrap(),Value::Int(-3));
        assert_eq!(aggregate("max",&negatives,"n").unwrap(),Value::Int(-2));
        let max=MAX_SAFE_INTEGER as i64;
        let large=records(&[max,max]);
        assert!(aggregate("sum",&large,"n").is_err());
        assert_eq!(aggregate("avg",&large,"n").unwrap(),Value::Int(max));
        assert_eq!(aggregate("sum",&records(&[max,max,-max]),"n").unwrap(),Value::Int(max));
        assert!(aggregate("sum",&records(&[1;33]),"n").is_err());
        assert!(aggregate("sum",&records(&[1]),"missing").is_err());
    }
}
