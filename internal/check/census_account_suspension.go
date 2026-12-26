// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"go/ast"
	"io/fs"
	"os"
	"strings"
)

const accountStatusApp = "internal/apps/kaname/api/account/"

// CensusAccountSuspensionStatusQuestion проверяет право на статус отдельно от
// обычного Get. Владелец сохраняет доступ к статусу при блокировке аккаунта.
func CensusAccountSuspensionStatusQuestion(root string) (string, error) {
	source, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer func() { _ = source.Close() }()
	return accountStatusProof(source.FS())
}

func accountStatusProof(source fs.FS) (string, error) {
	files, err := censusAuthoritySources(source, accountStatusApp, "account_suspension_control.go", "policy_partition_writer.go")
	if err != nil || files == nil {
		return "", err
	}
	if !accountStatusRoute(files) || !accountStatusDecision(files) {
		return "", nil
	}
	return "AccountSuspensionControl проверяет текущий сеанс и владельца либо identity_suspender на запрошенном аккаунте", nil
}

func accountStatusRoute(files map[string]*ast.File) bool {
	mount := files["cmd/kaname/grpc_register.go"]
	public := routeFunction(mount, "registerPublicServices")
	serve := files["cmd/kaname/serve.go"]
	wire := files["cmd/kaname/wiring.go"]
	if !censusServingRoot(serve, mount, "accountHandler") ||
		!uniqueAuthorityMount(files, "AccountService") ||
		!routeFieldType(wire, "services", "accountHandler", childAuthorityModule+strings.TrimSuffix(accountStatusApp, "/"), "Handler") ||
		!childAuthorityImports(mount, map[string]string{"iamv1": "pkg/api/kaname/cloud/iam/v1"}) ||
		!routeBindingUntouched(public, "svcs", "accountHandler") ||
		!childAuthorityStatements(public, `if svcs != nil && svcs.accountHandler != nil {
         iamv1.RegisterAccountServiceServer(srv, svcs.accountHandler)
    }`) {
		return false
	}
	run := routeFunction(serve, "runServe")
	install := childAuthorityStatementIndex(run, `if cfg.AuthorityProtocol.Participant() {
  if err := svcs.wireAccountSuspension(ctx,kanameRepo,opsRepo,fullStartup,stagedCredentialBundle); err != nil {
   return startupFailureAt(fmt.Errorf("account suspension authority: %w",err))
  }
 }`)
	if install < 0 || install >= childAuthorityStatementIndex(run, "registerPublicServices(publicAdmission.Registrar(grpcSrv), svcs, publicOperations)") {
		return false
	}

	startup := files["cmd/kaname/account_suspension_startup.go"]
	bind := routeMethod(startup, "services", "wireAccountSuspension")
	if !childAuthorityImports(startup, map[string]string{"kanamepg": strings.TrimSuffix(metadataPG, "/")}) ||
		!metadataWholeBody(bind,
			"if s == nil || s.accountHandler == nil || primary == nil || ops == nil { return kaname.ErrSemanticIdentityUnavailable }",
			"var control *kanamepg.AccountSuspensionControl", "var err error",
			`switch {
     case profile == nil:
       if staged == nil { return kaname.ErrSemanticIdentityUnavailable }
       control,err=kanamepg.NewAccountSuspensionControl(ctx,primary,staged,ops)
     case profile.publication == nil:
       control,err=kanamepg.NewAccountSuspensionControl(ctx,primary,profile.bundle,ops)
     default:
       publication:=profile.publication
       if publication.writers==nil || publication.snapshot==nil { return kaname.ErrSemanticIdentityUnavailable }
       pinned,e:=authzsnapshot.WithContext(ctx,publication.snapshot)
       if e!=nil{return e}
       control,err=kanamepg.BindAccountSuspensionControl(pinned,ops,publication.writers.accountAccessPolicy)
     }`, "if err!=nil{return err}", "s.accountHandler.WithSuspensionControl(control)", "return nil") {
		return false
	}

	handler := files[accountStatusApp+"suspension.go"]
	setter := routeMethod(handler, "Handler", "WithSuspensionControl")
	if !metadataWholeBody(setter, "h.suspension=control", "return h") ||
		!metadataExclusiveFieldWrites(files, accountStatusApp, "suspension", nil, setter.Body.List[0]) {
		return false
	}
	// Исключаем замену контроллера и повторный setter после успешной сборки.
	for name, file := range files {
		if !strings.HasPrefix(name, "cmd/kaname/") && !strings.HasPrefix(name, accountStatusApp) {
			continue
		}
		if routeAny(file, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.SelectorExpr:
				return v.Sel.Name == "WithSuspensionControl" && (file != startup || v.Pos() < bind.Body.List[5].Pos() || v.End() > bind.Body.List[5].End())
			case *ast.AssignStmt:
				for _, lhs := range v.Lhs {
					if s, ok := routeUnparen(lhs).(*ast.SelectorExpr); ok && s.Sel.Name == "accountHandler" {
						return true
					}
				}
			}
			return false
		}) {
			return false
		}
	}
	get := routeMethod(handler, "Handler", "GetSuspensionStatus")
	return childAuthorityStatementIndex(get,
		"if err:=shared.ValidateAccountID(req.GetAccountId());err!=nil{return nil,err}",
		`if h.suspension==nil{return nil,status.Error(codes.Unavailable,"account access control unavailable")}`,
		"s,err:=h.suspension.AccountAccessStatus(ctx,domain.AccountID(req.GetAccountId()))",
		"if err!=nil{return nil,err}") == 0
}

func accountStatusDecision(files map[string]*ast.File) bool {
	control := files[metadataPG+"account_suspension_control.go"]
	read := routeMethod(control, "AccountSuspensionControl", "AccountAccessStatus")
	login := routeMethod(control, "AccountSuspensionControl", "login")
	if !metadataWholeBody(read,
		"var empty domain.AccountAccessStatus", "g,err:=c.login(ctx,id,false)", "if err!=nil{return empty,err}",
		"w,err:=c.open(ctx,&g)", "if err!=nil{return empty,accessPublicError(err)}",
		"if err=w.Rollback(context.WithoutCancel(ctx));err!=nil{return empty,accessUnavailable()}", "return g.state,nil") ||
		!metadataWholeBody(login,
			"var g accountAccessGate",
			`if !domain.IsAccountID(string(id)){return g,status.Error(codes.InvalidArgument,"invalid account ID")}`,
			"login,ok,err:=authzguard.ResolveOperationLogin(ctx,c.sessions)", "if err!=nil{return g,accessUnavailable()}",
			`if !ok || login.Principal.Type!="user" || login.Principal.ID=="" || login.Session=="" || !login.Scope.Allows(id) { return g,accessDenied() }`,
			`acr:="1"`, `if changing {acr="2"}`, "if _,err=authzguard.RequirePublicPrincipalACR(ctx,acr); err!=nil{return g,err}",
			"g.actor,g.session,g.changing=domain.UserID(login.Principal.ID),login.Session,changing", "g.state.Account=id", "return g,nil") {
		return false
	}

	open := routeMethod(control, "AccountSuspensionControl", "open")
	if !metadataWholeBody(open,
		"ctx,writers,err:=c.policy(ctx)", "if err!=nil{return nil,err}",
		"if ctx==nil || writers==nil || writers.repo==nil || writers.repo.master!=c.sessions.pool{return nil,accessUnavailable()}",
		"id:=g.state.Account", `object:="account:"+string(id)`, `const relation="identity_suspender"`,
		`intent:=kaname.AuthorityWriteIntent{Kind:kaname.AuthorityResource,Bundle:writers.bundle,
            Plan:kaname.AuthorityFencePlan{Mode:kaname.AuthorityFenceAccounts,Accounts:[]domain.AccountID{id}},
            Owners:[]kaname.AuthorityOwnerRef{{Kind:"account",ID:string(id)}}}`,
		`read:=kaname.SemanticReadIntent{Actor:domain.Subject{Type:domain.SubjectTypeUser,ID:domain.SubjectID(g.actor)},
            Native:[]kaname.SemanticNativeQuestion{{Relation:relation,Object:object}}}`,
		"request,err:=semanticReadRequest(intent,read)", "if err!=nil{return nil,err}",
		"request.suspension=g", "opened,err:=writers.openPolicyWriter(ctx,request)",
		"if err!=nil{return nil,err}", "w:=opened.(*semanticAuthorityWriteTx)",
		"active,err:=accountAccessSessionCurrent(ctx,w.tx,g.actor,g.session,id,w.fence.decisionAt,g.changing)",
		`if err==nil && active && (g.changing || !g.owner) {
      active,err=w.SemanticRelationChecker().Check(ctx,"user:"+string(g.actor),relation,object)
    }`,
		`if err!=nil || !active {
      _=w.Rollback(context.WithoutCancel(ctx))
      if err!=nil {return nil,err}
      return nil,accessDenied()
    }`, "return w,nil") {
		return false
	}

	// База возвращает признак владельца для этого сеанса и целевого аккаунта.
	lock := routeMethod(control, "accountAccessGate", "lock")
	if !metadataWholeBody(lock, "var changed *time.Time",
		"err:=tx.QueryRow(ctx,`SELECT is_owner,is_suspended,current_revision,last_change,instance::text\n    FROM kaname.account_access_lock($1,$2,$3,$4)`,string(g.actor),string(g.session),string(g.state.Account),g.changing).Scan(&g.owner,&g.state.Suspended,&g.state.Revision,&changed,&g.generation)",
		"if errors.Is(err,pgx.ErrNoRows){return accessDenied()}", "if err!=nil{return err}",
		"g.state.ChangedAt=time.Time{}", "if changed!=nil{g.state.ChangedAt=changed.UTC()}", "return nil") {
		return false
	}
	policy := files[metadataPG+"policy_partition_writer.go"]
	entry := routeMethod(policy, "GrantPolicyWriters", "openPolicyWriter")
	if !metadataWholeBody(entry, "return p.openPolicyWriterWithProtection(ctx,in,p.protectPolicyPlan)") {
		return false
	}
	writer := routeMethod(policy, "GrantPolicyWriters", "openPolicyWriterWithProtection")
	if writer == nil || writer.Body == nil {
		return false
	}
	for _, stmt := range writer.Body.List {
		loop, ok := stmt.(*ast.ForStmt)
		if !ok {
			continue
		}
		return childAuthorityStatements(&ast.FuncDecl{Body: loop.Body},
			`w,e:=p.repo.enterAuthority(ctx,tx,intent,owners,intent.Plan.Mode,intent.Plan.Accounts,false,"decision",plan)`,
			"if e==nil && in.suspension!=nil{e=in.suspension.lock(ctx,w.tx)}",
			`if e==nil{in.groupNative.recordAdmissionStage("hold-policy"); e=protect(ctx,w,plan)}`)
	}
	return false
}
