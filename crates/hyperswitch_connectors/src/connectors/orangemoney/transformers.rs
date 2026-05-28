use common_utils::types::StringMinorUnit;
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    payment_method_data::{MobilePaymentData, PaymentMethodData},
    router_data::{AccessToken, ConnectorAuthType, RouterData},
    router_flow_types::refunds::{Execute, RSync},
    router_request_types::ResponseId,
    router_response_types::{PaymentsResponseData, RefundsResponseData},
    types::{PaymentsAuthorizeRouterData, RefundsRouterData},
};
use hyperswitch_interfaces::errors::ConnectorError;
use hyperswitch_masking::{ExposeInterface, Secret};
use serde::{Deserialize, Serialize};

use crate::types::{RefundsResponseRouterData, ResponseRouterData};

// ── Auth ──────────────────────────────────────────────────────────────────────

pub struct OrangemoneyAuthType {
    pub client_id: Secret<String>,
    pub client_secret: Secret<String>,
    pub merchant_key: Secret<String>,
}

impl TryFrom<&ConnectorAuthType> for OrangemoneyAuthType {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(auth: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth {
            ConnectorAuthType::SignatureKey {
                api_key,
                key1,
                api_secret,
            } => Ok(Self {
                client_id: api_key.to_owned(),
                client_secret: key1.to_owned(),
                merchant_key: api_secret.to_owned(),
            }),
            _ => Err(ConnectorError::FailedToObtainAuthType.into()),
        }
    }
}

// ── RouterData wrapper ────────────────────────────────────────────────────────

pub struct OrangemoneyRouterData<T> {
    pub amount: i64,
    pub router_data: T,
}

impl<T> From<(StringMinorUnit, T)> for OrangemoneyRouterData<T> {
    fn from((amount, item): (StringMinorUnit, T)) -> Self {
        Self {
            amount: amount.0.parse::<i64>().unwrap_or(0),
            router_data: item,
        }
    }
}

// ── Token response ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize)]
pub struct OrangemoneyTokenResponse {
    pub access_token: Secret<String>,
    pub expires_in: i64,
}

impl<F, T> TryFrom<ResponseRouterData<F, OrangemoneyTokenResponse, T, AccessToken>>
    for RouterData<F, T, AccessToken>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, OrangemoneyTokenResponse, T, AccessToken>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(AccessToken {
                token: item.response.access_token,
                expires: item.response.expires_in,
            }),
            ..item.data
        })
    }
}

// ── Authorize request ─────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct OrangemoneyPaymentsRequest {
    pub merchant_key: Secret<String>,
    pub currency: String,
    pub order_id: String,
    pub amount: i64,
    pub return_url: String,
    pub cancel_url: String,
    pub notif_url: String,
    pub lang: String,
    pub reference: String,
}

impl TryFrom<&OrangemoneyRouterData<&PaymentsAuthorizeRouterData>> for OrangemoneyPaymentsRequest {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: &OrangemoneyRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        match &item.router_data.request.payment_method_data {
            PaymentMethodData::MobilePayment(MobilePaymentData::OrangeMoney { .. }) => {}
            _ => {
                return Err(ConnectorError::NotSupported {
                    message: "Only OrangeMoney payment method is supported".to_string(),
                    connector: "orangemoney",
                }
                .into())
            }
        };

        let auth = OrangemoneyAuthType::try_from(&item.router_data.connector_auth_type)
            .change_context(ConnectorError::FailedToObtainAuthType)?;

        let return_url = item
            .router_data
            .request
            .router_return_url
            .clone()
            .unwrap_or_else(|| "https://example.com/return".to_string());

        let notif_url = item
            .router_data
            .request
            .webhook_url
            .clone()
            .unwrap_or_else(|| "".to_string());

        let order_id = item.router_data.connector_request_reference_id.clone();

        Ok(Self {
            merchant_key: auth.merchant_key,
            currency: item.router_data.request.currency.to_string(),
            order_id: order_id.clone(),
            amount: item.amount,
            return_url: return_url.clone(),
            cancel_url: return_url,
            notif_url,
            lang: "fr".to_string(),
            reference: order_id,
        })
    }
}

// ── Authorize response ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize)]
pub struct OrangemoneyPaymentData {
    pub payment_url: String,
    pub pay_token: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct OrangemoneyPaymentsResponse {
    pub status: String,
    pub message: Option<String>,
    pub data: Option<OrangemoneyPaymentData>,
}

impl<F, T> TryFrom<ResponseRouterData<F, OrangemoneyPaymentsResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, OrangemoneyPaymentsResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let connector_metadata = item
            .response
            .data
            .as_ref()
            .map(|d| serde_json::json!({ "payment_url": d.payment_url }));
        Ok(Self {
            status: common_enums::AttemptStatus::AuthenticationPending,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(
                    item.data.connector_request_reference_id.clone(),
                ),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
            }),
            ..item.data
        })
    }
}

// ── PSync response ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize)]
pub struct OrangemoneyStatusResponse {
    pub status: String,
    pub txnid: Option<String>,
    pub message: Option<String>,
}

pub fn orange_status_to_attempt_status(status: &str) -> common_enums::AttemptStatus {
    match status {
        "SUCCESS" => common_enums::AttemptStatus::Charged,
        "FAILED" | "CANCELLED" => common_enums::AttemptStatus::Failure,
        _ => common_enums::AttemptStatus::AuthenticationPending,
    }
}

impl<F, T> TryFrom<ResponseRouterData<F, OrangemoneyStatusResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, OrangemoneyStatusResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let status = orange_status_to_attempt_status(&item.response.status);
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(
                    item.data.connector_request_reference_id.clone(),
                ),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: item.response.txnid.clone(),
                network_txn_link_id: None,
                connector_response_reference_id: item.response.txnid,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
            }),
            ..item.data
        })
    }
}

// ── Refund ────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct OrangemoneyRefundRequest {
    pub amount: i64,
}

impl<F> TryFrom<&OrangemoneyRouterData<&RefundsRouterData<F>>> for OrangemoneyRefundRequest {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(item: &OrangemoneyRouterData<&RefundsRouterData<F>>) -> Result<Self, Self::Error> {
        Ok(Self {
            amount: item.amount,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OrangemoneyRefundStatus {
    Succeeded,
    Failed,
    #[serde(other)]
    Processing,
}

impl From<OrangemoneyRefundStatus> for common_enums::RefundStatus {
    fn from(item: OrangemoneyRefundStatus) -> Self {
        match item {
            OrangemoneyRefundStatus::Succeeded => Self::Success,
            OrangemoneyRefundStatus::Failed => Self::Failure,
            OrangemoneyRefundStatus::Processing => Self::Pending,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OrangemoneyRefundResponse {
    pub id: String,
    pub status: OrangemoneyRefundStatus,
}

impl TryFrom<RefundsResponseRouterData<Execute, OrangemoneyRefundResponse>>
    for RefundsRouterData<Execute>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: RefundsResponseRouterData<Execute, OrangemoneyRefundResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(RefundsResponseData {
                connector_refund_id: item.response.id,
                refund_status: common_enums::RefundStatus::from(item.response.status),
            }),
            ..item.data
        })
    }
}

impl TryFrom<RefundsResponseRouterData<RSync, OrangemoneyRefundResponse>>
    for RefundsRouterData<RSync>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: RefundsResponseRouterData<RSync, OrangemoneyRefundResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(RefundsResponseData {
                connector_refund_id: item.response.id,
                refund_status: common_enums::RefundStatus::from(item.response.status),
            }),
            ..item.data
        })
    }
}

// ── Error ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize)]
pub struct OrangemoneyErrorResponse {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
