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

pub struct MtnmomoAuthType {
    pub subscription_key: Secret<String>,
    pub api_user: Secret<String>,
    pub api_key: Secret<String>,
}

impl TryFrom<&ConnectorAuthType> for MtnmomoAuthType {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(auth: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth {
            ConnectorAuthType::SignatureKey {
                api_key,
                key1,
                api_secret,
            } => Ok(Self {
                subscription_key: api_key.to_owned(),
                api_user: key1.to_owned(),
                api_key: api_secret.to_owned(),
            }),
            _ => Err(ConnectorError::FailedToObtainAuthType.into()),
        }
    }
}

// ── RouterData wrapper ────────────────────────────────────────────────────────

pub struct MtnmomoRouterData<T> {
    pub amount: StringMinorUnit,
    pub router_data: T,
}

impl<T> From<(StringMinorUnit, T)> for MtnmomoRouterData<T> {
    fn from((amount, item): (StringMinorUnit, T)) -> Self {
        Self {
            amount,
            router_data: item,
        }
    }
}

// ── Token response ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize)]
pub struct MtnmomoTokenResponse {
    pub access_token: Secret<String>,
    pub token_type: String,
    pub expires_in: i64,
}

impl<F, T> TryFrom<ResponseRouterData<F, MtnmomoTokenResponse, T, AccessToken>>
    for RouterData<F, T, AccessToken>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, MtnmomoTokenResponse, T, AccessToken>,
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
#[serde(rename_all = "camelCase")]
pub struct MtnmomoPayer {
    pub party_id_type: String,
    pub party_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MtnmomoPaymentsRequest {
    pub amount: StringMinorUnit,
    pub currency: String,
    pub external_id: String,
    pub payer: MtnmomoPayer,
    pub payer_message: String,
    pub payee_note: String,
}

impl TryFrom<&MtnmomoRouterData<&PaymentsAuthorizeRouterData>> for MtnmomoPaymentsRequest {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: &MtnmomoRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        let msisdn = match &item.router_data.request.payment_method_data {
            PaymentMethodData::MobilePayment(MobilePaymentData::MtnMobileMoney { msisdn }) => {
                msisdn.clone()
            }
            _ => {
                return Err(ConnectorError::NotSupported {
                    message: "Only MtnMobileMoney payment method is supported".to_string(),
                    connector: "mtnmomo",
                }
                .into())
            }
        };
        Ok(Self {
            amount: item.amount.to_owned(),
            currency: item.router_data.request.currency.to_string(),
            external_id: item.router_data.connector_request_reference_id.clone(),
            payer: MtnmomoPayer {
                party_id_type: "MSISDN".to_string(),
                party_id: msisdn.expose(),
            },
            payer_message: "Payment for traffic infraction".to_string(),
            payee_note: "Traffic fine payment".to_string(),
        })
    }
}

// ── Payment status ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MtnmomoPaymentStatus {
    Successful,
    Failed,
    Pending,
}

impl From<MtnmomoPaymentStatus> for common_enums::AttemptStatus {
    fn from(status: MtnmomoPaymentStatus) -> Self {
        match status {
            MtnmomoPaymentStatus::Successful => Self::Charged,
            MtnmomoPaymentStatus::Failed => Self::Failure,
            MtnmomoPaymentStatus::Pending => Self::AuthenticationPending,
        }
    }
}

// ── Authorize response (202 — empty body) ────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MtnmomoPaymentsResponse {
    pub status: Option<MtnmomoPaymentStatus>,
    #[serde(rename = "financialTransactionId")]
    pub financial_transaction_id: Option<String>,
}

impl<F, T> TryFrom<ResponseRouterData<F, MtnmomoPaymentsResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, MtnmomoPaymentsResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let status = item
            .response
            .status
            .map(common_enums::AttemptStatus::from)
            .unwrap_or(common_enums::AttemptStatus::AuthenticationPending);
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(
                    item.data.connector_request_reference_id.clone(),
                ),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: item.response.financial_transaction_id,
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
#[serde(rename_all = "camelCase")]
pub struct MtnmomoSyncResponse {
    pub status: MtnmomoPaymentStatus,
    pub financial_transaction_id: Option<String>,
    pub external_id: Option<String>,
}

impl<F, T> TryFrom<ResponseRouterData<F, MtnmomoSyncResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, MtnmomoSyncResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let status = common_enums::AttemptStatus::from(item.response.status);
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(
                    item.data.connector_request_reference_id.clone(),
                ),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: item.response.financial_transaction_id.clone(),
                network_txn_link_id: None,
                connector_response_reference_id: item.response.financial_transaction_id,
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
pub struct MtnmomoRefundRequest {
    pub amount: StringMinorUnit,
}

impl<F> TryFrom<&MtnmomoRouterData<&RefundsRouterData<F>>> for MtnmomoRefundRequest {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(item: &MtnmomoRouterData<&RefundsRouterData<F>>) -> Result<Self, Self::Error> {
        Ok(Self {
            amount: item.amount.to_owned(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MtnmomoRefundStatus {
    Succeeded,
    Failed,
    #[serde(other)]
    Processing,
}

impl From<MtnmomoRefundStatus> for common_enums::RefundStatus {
    fn from(item: MtnmomoRefundStatus) -> Self {
        match item {
            MtnmomoRefundStatus::Succeeded => Self::Success,
            MtnmomoRefundStatus::Failed => Self::Failure,
            MtnmomoRefundStatus::Processing => Self::Pending,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MtnmomoRefundResponse {
    pub id: String,
    pub status: MtnmomoRefundStatus,
}

impl TryFrom<RefundsResponseRouterData<Execute, MtnmomoRefundResponse>>
    for RefundsRouterData<Execute>
{
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: RefundsResponseRouterData<Execute, MtnmomoRefundResponse>,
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

impl TryFrom<RefundsResponseRouterData<RSync, MtnmomoRefundResponse>> for RefundsRouterData<RSync> {
    type Error = error_stack::Report<ConnectorError>;
    fn try_from(
        item: RefundsResponseRouterData<RSync, MtnmomoRefundResponse>,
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
pub struct MtnmomoErrorResponse {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
