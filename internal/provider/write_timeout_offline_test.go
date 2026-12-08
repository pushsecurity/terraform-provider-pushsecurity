package provider

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// The tests in this file time a write out the way the API's gateway does, with
// a 504 that says nothing about whether the write happened, and check that the
// apply still succeeds and does the write once. Each runs twice: with the
// write carried out before the 504, and with it never carried out.

var timeoutOutcomes = []struct {
	name string
	acts bool
}{
	{"acted before timing out", true},
	{"timed out without acting", false},
}

// TestWriteTimeout_blockedURL: adding a pattern the list already holds stores
// it once, so a timed-out add is sent again.
func TestWriteTimeout_blockedURL(t *testing.T) {
	for _, outcome := range timeoutOutcomes {
		t.Run(outcome.name, func(t *testing.T) {
			stub := offlineTenant(t)
			stub.timeOutNext(http.MethodPost, "/v1/controls/blockedUrls", 1, outcome.acts)

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config: `resource "pushsecurity_blocked_url" "test" { pattern = "tf-acc-one.example.com" }`,
					Check:  checkStoredBlockedURLs("*://tf-acc-one.example.com/*"),
					ConfigPlanChecks: resource.ConfigPlanChecks{
						PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
					},
				}},
			})
		})
	}
}

// TestWriteTimeout_employeeCreate: creating an employee is an upsert, so a
// timed-out create is sent again and the tenant ends up with one record.
func TestWriteTimeout_employeeCreate(t *testing.T) {
	for _, outcome := range timeoutOutcomes {
		t.Run(outcome.name, func(t *testing.T) {
			stub := offlineTenant(t)
			stub.timeOutNext(http.MethodPost, "/v1/employees", 1, outcome.acts)

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config: `
resource "pushsecurity_employee" "test" {
  email      = "grace@example.com"
  first_name = "Grace"
  last_name  = "Hopper"
}
`,
					Check: func(s *terraform.State) error {
						e, ok := stub.employee("grace@example.com")
						if !ok {
							return errors.New("the tenant does not hold the employee after apply")
						}
						if got := s.RootModule().Resources[employeeAddr].Primary.Attributes["employee_id"]; got != e.ID {
							return fmt.Errorf("employee_id = %q, the tenant assigned %q", got, e.ID)
						}
						if n := stub.employeesCreated(); n != 1 {
							return fmt.Errorf("created %d employees, want 1", n)
						}
						return nil
					},
					ConfigPlanChecks: resource.ConfigPlanChecks{
						PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
					},
				}},
			})
		})
	}
}

// TestWriteTimeout_merge: merging a secondary that is already gone does
// nothing, so a timed-out merge is sent again.
func TestWriteTimeout_merge(t *testing.T) {
	for _, outcome := range timeoutOutcomes {
		t.Run(outcome.name, func(t *testing.T) {
			stub := offlineTenant(t)
			stub.addEmployee("ada@example.org", "Ada", "Lovelace", true)
			stub.addEmployee("ada.admin@example.org", "Ada", "Lovelace", true)
			stub.timeOutNext(http.MethodPost, "/v1/employees/", 1, outcome.acts)

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config: testMergeAdaAdmin,
					Check:  checkMerged(stub, "ada.admin@example.org"),
					ConfigPlanChecks: resource.ConfigPlanChecks{
						PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
					},
				}},
			})
		})
	}
}

// TestWriteTimeout_mergeFinishesLate: a merge that timed out can still be
// moving the secondary's accounts when the retry is answered, so the
// secondary is given time to go before the merge is called a failure.
func TestWriteTimeout_mergeFinishesLate(t *testing.T) {
	stub := offlineTenant(t)
	stub.addEmployee("ada@example.org", "Ada", "Lovelace", true)
	adminID := stub.addEmployee("ada.admin@example.org", "Ada", "Lovelace", true)
	stub.timeOutNext(http.MethodPost, "/v1/employees/", 1, true)
	stub.mergeLandsLate(adminID, 3)
	shortenMergeSettleWait(t, time.Minute)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: testMergeAdaAdmin,
			Check:  checkMerged(stub, "ada.admin@example.org"),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

const testMergeAdaAdmin = `
resource "pushsecurity_employee_merge" "test" {
  primary_email    = "ada@example.org"
  secondary_emails = ["ada.admin@example.org"]
}
`

// TestWriteTimeout_detectionCreateRetried: a create that times out and does
// not appear while the provider waits for it is sent again, in the same apply.
func TestWriteTimeout_detectionCreateRetried(t *testing.T) {
	stub := offlineTenant(t)
	log := logRequests(t)
	shortenTimedOutCreateWait(t, 200*time.Millisecond)
	stub.timeOutNextCreates(1, false, 0)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkStoredDetections(),
		Steps: []resource.TestStep{{
			Config: testAccDetectionOneRule,
			Check: resource.ComposeAggregateTestCheckFunc(
				checkStoredDetection("CUSTOM_TF_ACCEPTANCE_DETECTION", "Tf acceptance detection",
					testDetectionLogic, storedDetectionWarnRule),
				checkDetectionCreates(log, 2),
			),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

// TestWriteTimeout_detectionCreateLandsAfterLooking: a create that timed out
// and lands only after the provider stopped looking for it makes the next
// attempt a conflict, and is adopted then, with a warning.
func TestWriteTimeout_detectionCreateLandsAfterLooking(t *testing.T) {
	stub := offlineTenant(t)
	log := logRequests(t)
	diags := &diagnosticLog{}
	shortenTimedOutCreateWait(t, 200*time.Millisecond)
	// Never seen while the provider looks: it lands when the retry arrives.
	stub.timeOutNextCreates(1, true, 1_000_000)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: diags.factories(),
		CheckDestroy:             checkStoredDetections(),
		Steps: []resource.TestStep{{
			Config: testAccDetectionOneRule,
			Check: resource.ComposeAggregateTestCheckFunc(
				checkWarned(diags, "Custom detection created after the request timed out"),
				checkStoredDetection("CUSTOM_TF_ACCEPTANCE_DETECTION", "Tf acceptance detection",
					testDetectionLogic, storedDetectionWarnRule),
				checkDetectionCreates(log, 2),
			),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

// checkDetectionCreates asserts how many custom detection creates the
// provider has sent so far.
func checkDetectionCreates(log *requestLog, want int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		var got int
		for _, r := range log.all() {
			if r.path == customDetectionsPath && r.method == http.MethodPost {
				got++
			}
		}
		if got != want {
			return fmt.Errorf("the provider sent %d creates, want %d", got, want)
		}
		return nil
	}
}

// shortenMergeSettleWait makes the provider read a merged secondary back for at
// most wait, every millisecond, for the rest of the test.
func shortenMergeSettleWait(t *testing.T, wait time.Duration) {
	t.Helper()
	prevWait, prevPoll := mergeSettleWait, mergeSettlePoll
	mergeSettleWait, mergeSettlePoll = wait, time.Millisecond
	t.Cleanup(func() { mergeSettleWait, mergeSettlePoll = prevWait, prevPoll })
}
