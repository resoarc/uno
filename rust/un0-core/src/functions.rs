//! Pure scalar functions with lexical block scope and total return checking.
use crate::{DeclaredType as T, Expr, Value, UnResult, err};
use crate::vm::Vm;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub enum FunctionStmt {
    Let(String, Option<T>, Expr),
    Set(String, Expr),
    If(Expr, Vec<FunctionStmt>, Vec<FunctionStmt>),
    Return(Expr),
}
#[derive(Clone, Debug)]
pub struct FunctionDef {
    pub name:String,
    pub params:Vec<(String,T)>,
    pub result:T,
    pub body:Vec<FunctionStmt>,
}
impl FunctionDef {
    pub(crate) fn validate(&self)->UnResult<()> {
        let mut scope=BTreeMap::new();
        for (name,kind) in &self.params {
            if scope.insert(name.clone(),*kind).is_some(){return err("Duplicate function parameter");}
        }
        let mut budget=128usize;
        if !check_block(&self.body,&mut scope,self.result,0,&mut budget)? {
            return err("Function must return on every path");
        }
        Ok(())
    }
}
fn spend(budget:&mut usize)->UnResult<()> {
    if *budget==0{return err("Function body quota exceeded");}
    *budget-=1; Ok(())
}
fn check_block(body:&[FunctionStmt],scope:&mut BTreeMap<String,T>,result:T,depth:usize,budget:&mut usize)->UnResult<bool>{
    if depth>8{return err("Function block depth exceeded");}
    let mut returned=false;
    for stmt in body {
        spend(budget)?;
        if returned{return err("Unreachable function statement");}
        match stmt {
            FunctionStmt::Let(name,declared,expr)=>{
                if scope.contains_key(name){return err("Duplicate function local");}
                let actual=infer(expr,scope,0,budget)?;
                if declared.is_some_and(|t|t!=actual){return err("Function local type mismatch");}
                scope.insert(name.clone(),actual);
            }
            FunctionStmt::Set(name,expr)=>{
                let expected=scope.get(name).ok_or("Function cannot set outer variable")?;
                if infer(expr,scope,0,budget)?!=*expected{return err("Function local type mismatch");}
            }
            FunctionStmt::If(cond,yes,no)=>{
                if infer(cond,scope,0,budget)?!=T::Bool{return err("Function condition requires bool");}
                let a=check_block(yes,&mut scope.clone(),result,depth+1,budget)?;
                let b=check_block(no,&mut scope.clone(),result,depth+1,budget)?;
                returned=a&&b;
            }
            FunctionStmt::Return(expr)=>{
                if infer(expr,scope,0,budget)?!=result{return err("Function return type mismatch");}
                returned=true;
            }
        }
    }
    Ok(returned)
}
fn infer(e:&Expr,scope:&BTreeMap<String,T>,depth:usize,budget:&mut usize)->UnResult<T>{
    if depth>32{return err("Function expression quota exceeded");}
    spend(budget)?;
    match e {
        Expr::Literal(Value::Int(_))=>Ok(T::Int),
        Expr::Literal(Value::Bool(_))=>Ok(T::Bool),
        Expr::Literal(Value::Text(_))=>Ok(T::Text),
        Expr::Var(k)=>scope.get(k).copied().ok_or("Function cannot capture outer variables".into()),
        Expr::Unary(op,x)=>match (op.as_str(),infer(x,scope,depth+1,budget)?) {
            ("-",T::Int)=>Ok(T::Int),("not",T::Bool)=>Ok(T::Bool),
            _=>err("Function unary type mismatch"),
        },
        Expr::Binary(op,a,b)=>{
            let a=infer(a,scope,depth+1,budget)?;
            let b=infer(b,scope,depth+1,budget)?;
            if a!=b{return err("Function operand type mismatch");}
            match (op.as_str(),a){
                ("=="|"!=",_)=>Ok(T::Bool),
                ("<"|"<="|">"|">=",T::Int|T::Text)=>Ok(T::Bool),
                ("and"|"or",T::Bool)=>Ok(T::Bool),
                ("+",T::Text)=>Ok(T::Text),
                ("+"|"-"|"*"|"/",T::Int)=>Ok(T::Int),
                _=>err("Function operator type mismatch"),
            }
        }
        _=>err("Function body permits scalar expressions only; calls and capabilities forbidden"),
    }
}
/// The caller has already installed an isolated scalar frame. Only branch-local
/// bindings are removed at block exit; assignments to existing locals survive.
pub(crate) fn execute(vm:&mut Vm,body:&[FunctionStmt],depth:usize)->UnResult<Option<Value>>{
    let keys:Vec<String>=vm.vars.keys().cloned().collect();
    let result=(||{
        for stmt in body {
            vm.tick()?;
            match stmt {
                FunctionStmt::Let(name,declared,expr)=>{
                    let value=vm.value(expr,depth)?;
                    if let Some(t)=declared{t.check(&value)?;}
                    if vm.vars.contains_key(name){return err("Duplicate function local");}
                    vm.vars.insert(name.clone(),value);
                }
                FunctionStmt::Set(name,expr)=>{
                    let value=vm.value(expr,depth)?;
                    let old=vm.vars.get(name).ok_or("Unknown function local")?;
                    if old.kind()!=value.kind(){return err("Function local type mismatch");}
                    vm.vars.insert(name.clone(),value);
                }
                FunctionStmt::If(cond,yes,no)=>{
                    let branch=match vm.value(cond,depth)?{
                        Value::Bool(true)=>yes,Value::Bool(false)=>no,
                        _=>return err("Function condition requires bool"),
                    };
                    if let Some(v)=execute(vm,branch,depth+1)?{return Ok(Some(v));}
                }
                FunctionStmt::Return(expr)=>return Ok(Some(vm.value(expr,depth)?)),
            }
        }
        Ok(None)
    })();
    vm.vars.retain(|name,_|keys.contains(name));
    result
}
