// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

// List scans candidates in keyset order until it has a visible page and a
// visible lookahead row. An explicit or issued account selects memberships. The
// unscoped path judges global identities and preserves its self floor.

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/safeconv"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

type ListUsersUseCase struct {
	repo Repo
	// relationQueries supplies a verdict for every candidate that needs one.
	relationQueries clients.RelationQueries

	// listScan — узкий порт наблюдаемости стоимости страницы (kacho#653).
	// Не провязан ⇒ наблюдение выключено, а не сломано.
	listScan shared.ListScanRecorder
}

func NewListUsersUseCase(r Repo) *ListUsersUseCase {
	return &ListUsersUseCase{repo: r}
}

// WithListScanRecorder провязывает съём стоимости страницы (kacho#653).
func (uc *ListUsersUseCase) WithListScanRecorder(rec shared.ListScanRecorder) *ListUsersUseCase {
	uc.listScan = rec
	return uc
}

func (uc *ListUsersUseCase) WithRelationStore(relations clients.RelationQueries) *ListUsersUseCase {
	uc.relationQueries = relations
	return uc
}

// fgaUserType is the model object type for global identities.
const fgaUserType = "iam_user"
const userPagePrefix = "uv2."

func (uc *ListUsersUseCase) Execute(ctx context.Context, f user.ListFilter) ([]domain.User, string, error) {
	// C7 — формат ПЕРВЫМ стейтментом, до решения о том, кто спрашивает. Ниже
	// стоит замыкание по личности: анонимный вызывающий до репозитория не
	// доходит, поэтому проверка, живущая только там, для него не исполняется, и
	// один и тот же мусорный курсор получал бы разный ответ в зависимости от
	// того, что вызывающему выдано.
	after, err := scopedpage.Parse(userPagePrefix, f.PageToken, int64(f.PageSize))
	if err != nil {
		return nil, "", err
	}
	if f.AccountID != "" {
		if _, err := user.ParseProfileFilter(f.Filter); err != nil {
			return nil, "", shared.MapRepoErr(err)
		}
	}
	// Anonymous → empty (default-deny) ДО любого FGA-вызова. authzguard.IsAnonymous
	// относит сюда и не-forwarded principal (api-gateway не передал заголовки →
	// system/bootstrap fallback) — fail-closed, без unfiltered-обхода.
	if authzguard.IsAnonymous(ctx) {
		return []domain.User{}, "", nil
	}
	principal := operations.PrincipalFromContext(ctx)

	if _, ok := authzguard.SubjectFromPrincipal(principal); !ok {
		// Тип принципала, который не резолвится в субъект модели, видит пусто.
		return []domain.User{}, "", nil
	}
	if uc.relationQueries == nil {
		return nil, "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}

	view, err := shared.OpenResourceRead(ctx, uc.repo, nil, uc.relationQueries)
	if err != nil {
		return nil, "", err
	}
	defer view.Close(ctx)
	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	if !ok {
		return []domain.User{}, "", nil
	}
	page := scopedpage.View{Prefix: userPagePrefix, Login: login, Account: f.AccountID, Filter: f.Filter}
	account, selected := login.Selection(f.AccountID)
	if !selected {
		if after != nil {
			return nil, "", shared.InvalidArg("page_token", "Illegal argument page_token")
		}
		return []domain.User{}, "", nil
	}
	if f.AccountID == "" && account != "" {
		if _, err := user.ParseProfileFilter(f.Filter); err != nil {
			return nil, "", shared.MapRepoErr(err)
		}
	}
	f.AccountID = account
	bound := *uc
	uc = &bound
	uc.repo = view.Repo
	uc.relationQueries = view.Queries

	var clusterAdmin bool
	if f.AccountID == "" {
		clusterAdmin, err = authzguard.SubjectIsClusterAdminE(ctx, uc.relationQueries, login.Subject)
		if err != nil {
			return nil, "", shared.MapRepoErr(iamerr.ErrUnavailable)
		}
	}

	rd, err := uc.repo.Reader(ctx)
	if err != nil {
		return nil, "", shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	var scope visibility.Scope
	if account == "" {
		scope, err = uc.subjectScope(ctx, rd, principal, clusterAdmin)
		if err != nil {
			return nil, "", err
		}
	}
	page.Visibility, err = scopedpage.Visibility(ctx, view, account, scope, fgaUserType)
	if err != nil {
		return nil, "", err
	}
	if _, err = page.Unwrap(ctx, f.PageToken, after); err != nil {
		return nil, "", err
	}
	if account != "" {
		// The membership relation decides every profile, including self.
		return uc.collectVisiblePage(ctx, rd.Users(), page, "", nil, f, after)
	}
	// Self-floor: юзер всегда видит собственную запись, независимо от
	// FGA-материализации (паритет с GetUser.IsSelf). Защищает от отсутствующего/
	// протухшего subject self-tuple.
	//
	// Собственный id держится ОТДЕЛЬНОЙ величиной, а не только внутри набора
	// кандидатов: набор отвечает «эту строку стоит прочитать», пол — «эту строку
	// вызывающий видит», и это разные утверждения. Слить их значило бы сделать
	// всякого кандидата видимым.
	self := ""
	if principal.Type == domain.PrincipalTypeUser && principal.ID != "" {
		self = principal.ID
	}
	candidates := scope.Candidates(fgaUserType)
	if candidates != nil && self != "" {
		objects := make([]string, 0, len(candidates.ObjectIDs)+1)
		objects = append(objects, candidates.ObjectIDs...)
		candidates.ObjectIDs = append(objects, self)
	}
	return uc.collectVisiblePage(ctx, rd.Users(), page, self, candidates, f, after)
}

// subjectScope resolves the structural facts of the caller once per request.
//
// A reader that cannot answer them is a REFUSAL, not a licence to list
// un-narrowed: "I have nothing to narrow with" and "you may see nothing" are
// different facts, and the second must never be produced by the first.
func (uc *ListUsersUseCase) subjectScope(
	ctx context.Context, rd kanamerepo.Reader, principal operations.Principal, clusterAdmin bool,
) (visibility.Scope, error) {
	vr := rd.Visibility()
	if vr == nil {
		return visibility.Scope{}, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	scope, err := vr.ScopeOf(ctx, visibility.Subject{Type: principal.Type, ID: principal.ID})
	if err != nil {
		return visibility.Scope{}, shared.MapRepoErr(err)
	}
	// A cloud administrator's candidates are not narrowed: he holds no per-object
	// row anywhere, so any narrowing by iam's tables would be narrower than the
	// model.
	if clusterAdmin {
		scope.Unrestricted = true
	}
	return scope, nil
}

// collectVisiblePage fills a page in the repository's keyset order.
func (uc *ListUsersUseCase) collectVisiblePage(
	ctx context.Context, users user.ReaderIface, page scopedpage.View, self string,
	candidates *visibility.PageScope, f user.ListFilter, after *pagetoken.Cursor,
) ([]domain.User, string, error) {
	var profiles user.ProfileReader
	if f.AccountID != "" {
		var ok bool
		profiles, ok = users.(user.ProfileReader)
		if !ok {
			return nil, "", shared.MapRepoErr(iamerr.ErrUnavailable)
		}
	}
	want := shared.EffectiveListPageSize(f.PageSize)
	// One row beyond the page: a non-empty token is issued only when a visible row
	// past this page has ALREADY been read and judged (C2).
	need := want + 1
	// Насыщающее сужение, а не голое int32(need): величина здесь заведомо мала
	// (want ≤ MaxListPageSize), но «заведомо» — рассуждение автора, а не свойство
	// типа, и проверяющий переполнение анализатор его не знает. Общий helper
	// делает границу свойством кода.
	chunk := safeconv.IntToInt32(need)
	if chunk > shared.MaxListPageSize {
		chunk = shared.MaxListPageSize
	}

	var cursor *user.Cursor
	if after != nil {
		cursor = &user.Cursor{CreatedAt: after.CreatedAt, ID: after.ID}
	}

	// Собственный аккумулятор, а не массив репозитория: `rows[:0]` затирает и
	// отобранное, и опережающую строку, до которой вердикт ещё не дошёл.
	visible := make([]domain.User, 0, need)

	scan := shared.ListScan{}
	for len(visible) < need {
		rows, _, err := users.List(ctx, user.ListFilter{
			AccountID:  f.AccountID,
			AccountIDs: f.AccountIDs,
			Filter:     f.Filter,
			PageSize:   chunk,
			After:      cursor,
			Candidates: candidates,
		})
		if err != nil {
			return nil, "", shared.MapRepoErr(err)
		}
		if len(rows) == 0 {
			break
		}
		scan.AddBatch(len(rows))
		last := rows[len(rows)-1]
		cursor = &user.Cursor{CreatedAt: last.CreatedAt, ID: string(last.ID)}

		var judged []domain.User
		if profiles != nil {
			judged, err = uc.judgeMembershipProfiles(ctx, profiles, page.Login.Subject, f.AccountID, rows)
		} else {
			judged, err = uc.judge(ctx, page.Login.Subject, self, rows)
		}
		if err != nil {
			return nil, "", err
		}
		visible = append(visible, judged...)

		if len(rows) < int(chunk) {
			break // кандидаты исчерпаны
		}
	}

	// Токен считается от последней ОТДАННОЙ видимой строки в keyset-порядке —
	// том самом, в котором их вернул обход.
	scan.Report(ctx, uc.listScan, "user")

	if len(visible) > want {
		boundary := visible[want-1]
		return visible[:want], page.Token(ctx, pagetoken.Cursor{
			CreatedAt: boundary.CreatedAt,
			ID:        string(boundary.ID),
		}), nil
	}
	return visible, "", nil
}

// judge keeps the rows this caller may see, in the order they were read.
//
// The self floor answers first and asks the model nothing; everything else is
// decided by the model. Fail-closed: a verdict that could not be obtained aborts
// the request (UNAVAILABLE).
func (uc *ListUsersUseCase) judge(
	ctx context.Context, subject, self string, rows []domain.User,
) ([]domain.User, error) {
	ask := make([]string, 0, len(rows))
	for _, u := range rows {
		if string(u.ID) != self {
			ask = append(ask, string(u.ID))
		}
	}
	granted, err := uc.visibleSet(ctx, subject, fgaUserType, ask)
	if err != nil {
		return nil, err
	}
	out := make([]domain.User, 0, len(rows))
	for _, u := range rows {
		if string(u.ID) == self || granted[string(u.ID)] {
			out = append(out, u)
		}
	}
	return out, nil
}

// judgeMembershipProfiles resolves membership IDs for the whole candidate chunk
// and applies the same relation as the point read.
func (uc *ListUsersUseCase) judgeMembershipProfiles(
	ctx context.Context, profiles user.ProfileReader, subject string, accountID domain.AccountID, rows []domain.User,
) ([]domain.User, error) {
	ids := make([]domain.UserID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	memberships, err := profiles.MembershipProfileIDs(ctx, accountID, ids)
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	ask := make([]string, 0, len(rows))
	for _, row := range rows {
		if id := memberships[row.ID]; id != "" {
			ask = append(ask, string(id))
		}
	}
	granted, err := uc.visibleSet(ctx, subject, membershipProfileType, ask)
	if err != nil {
		return nil, err
	}
	out := make([]domain.User, 0, len(rows))
	for _, row := range rows {
		if granted[string(memberships[row.ID])] {
			out = append(out, membershipProfile(row))
		}
	}
	return out, nil
}

func (uc *ListUsersUseCase) visibleSet(ctx context.Context, subject, objectType string, ids []string) (map[string]bool, error) {
	visible, err := authzfilter.VisibleSet(ctx, uc.relationQueries, subject, objectType, ids)
	if err != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	return visible, nil
}
