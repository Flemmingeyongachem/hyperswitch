// Validate status 2xx
pm.test("[GET]::/payments/:id - Status code is 2xx", function () {
  pm.response.to.be.success;
});

// Validate if response header has matching content-type
pm.test("[GET]::/payments/:id - Content-Type is application/json", function () {
  pm.expect(pm.response.headers.get("Content-Type")).to.include(
    "application/json",
  );
});

// Validate if response has JSON Body
pm.test("[GET]::/payments/:id - Response has JSON Body", function () {
  pm.response.to.have.jsonBody();
});

// Set response object as internal variable
let jsonData = {};
try {
  jsonData = pm.response.json();
} catch (e) {}

// Response body should have value "succeeded" or "authentication_pending" for "status"
if (jsonData?.status) {
  pm.test(
    "[GET]::/payments/:id - Content check if value for 'status' is a valid terminal or pending state",
    function () {
      pm.expect(jsonData.status).to.be.oneOf([
        "succeeded",
        "authentication_pending",
        "failed",
      ]);
    },
  );
}
