use axum::Json;
use axum::extract::{Extension, State};
use tensorzero_auth::middleware::{
    AdminAuthorized, RequestApiKeyExtension, RequestTenantScope, request_tenant_scope,
};
use tensorzero_types::inference_filters::{InferenceFilter, TagComparisonOperator, TagFilter};
use tracing::instrument;

use crate::config::Config;
use crate::db::inferences::{InferenceQueries, ListInferencesParams};
use crate::endpoints::inference::API_KEY_PUBLIC_ID_TAG;
use crate::error::Error;
use crate::stored_inference::StoredInferenceDatabase;
use crate::utils::gateway::{AppState, StructuredJson};

use super::types::{GetInferencesRequest, GetInferencesResponse, ListInferencesRequest};

/// Builds the tag filter that restricts inferences to those written by
/// `api_key_public_id`.
///
/// Inference rows carry no organization column, so the
/// `tensorzero::api_key_public_id` tag recorded at inference time is the
/// per-tenant ownership marker (adversarial review M1). Limitation: inferences
/// written before this tag existed, or without an authenticated tenant key
/// (auth-less deployments, internal requests), are only visible to callers
/// running unscoped (operators or single-tenant mode).
pub(crate) fn tenant_scope_filter(api_key_public_id: &str) -> InferenceFilter {
    InferenceFilter::Tag(TagFilter {
        key: API_KEY_PUBLIC_ID_TAG.to_string(),
        value: api_key_public_id.to_string(),
        comparison_operator: TagComparisonOperator::Equal,
    })
}

/// Handler for the POST `/v1/inferences/get_inferences` endpoint.
/// Retrieves specific inferences by their IDs.
///
/// Tenant-scoped (adversarial review M1): callers authenticated with a tenant
/// API key only retrieve inferences written by that key; the operator token
/// and auth-less deployments see everything.
#[instrument(name = "inferences.v1.get_inferences", skip(app_state, request))]
pub async fn get_inferences_handler(
    State(app_state): AppState,
    api_key_ext: Option<axum::extract::Extension<RequestApiKeyExtension>>,
    admin_ext: Option<Extension<AdminAuthorized>>,
    StructuredJson(request): StructuredJson<GetInferencesRequest>,
) -> Result<Json<GetInferencesResponse>, Error> {
    let database = app_state.get_delegating_database();
    let response = match request_tenant_scope(api_key_ext.as_deref(), admin_ext.as_deref()) {
        RequestTenantScope::Unrestricted => {
            get_inferences(&app_state.config, &database, request).await?
        }
        RequestTenantScope::Scoped { public_id } => {
            get_inferences_for_api_key(&app_state.config, &database, request, &public_id).await?
        }
    };
    Ok(Json(response))
}

pub async fn get_inferences(
    config: &Config,
    database: &impl InferenceQueries,
    request: GetInferencesRequest,
) -> Result<GetInferencesResponse, Error> {
    get_inferences_with_filter(config, database, request, None).await
}

/// Like [`get_inferences`], but additionally restricts results to inferences
/// tagged with `tensorzero::api_key_public_id = api_key_public_id`.
pub async fn get_inferences_for_api_key(
    config: &Config,
    database: &impl InferenceQueries,
    request: GetInferencesRequest,
    api_key_public_id: &str,
) -> Result<GetInferencesResponse, Error> {
    let scope_filter = tenant_scope_filter(api_key_public_id);
    get_inferences_with_filter(config, database, request, Some(&scope_filter)).await
}

async fn get_inferences_with_filter(
    config: &Config,
    database: &impl InferenceQueries,
    request: GetInferencesRequest,
    filter: Option<&InferenceFilter>,
) -> Result<GetInferencesResponse, Error> {
    // If no IDs are provided, return an empty response.
    if request.ids.is_empty() {
        return Ok(GetInferencesResponse { inferences: vec![] });
    }

    // TODO(shuyangli): Consider restricting the number of inferences to return to avoid unbounded queries.
    let params = ListInferencesParams {
        ids: Some(&request.ids),
        function_name: request.function_name.as_deref(),
        output_source: request.output_source,
        filters: filter,
        limit: u32::MAX,
        offset: 0,
        ..Default::default()
    };

    let inferences_storage = database.list_inferences(config, &params).await?;
    let inferences = inferences_storage
        .into_iter()
        .map(StoredInferenceDatabase::into_stored_inference)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(GetInferencesResponse { inferences })
}

/// Handler for the POST `/v1/inferences/list_inferences` endpoint.
/// Lists inferences with optional filtering, pagination, and sorting.
///
/// Tenant-scoped (adversarial review M1): callers authenticated with a tenant
/// API key only list inferences written by that key (the scope filter is ANDed
/// with any caller-provided filters); the operator token and auth-less
/// deployments see everything.
#[instrument(name = "inferences.v1.list_inferences", skip(app_state, request))]
pub async fn list_inferences_handler(
    State(app_state): AppState,
    api_key_ext: Option<axum::extract::Extension<RequestApiKeyExtension>>,
    admin_ext: Option<Extension<AdminAuthorized>>,
    StructuredJson(request): StructuredJson<ListInferencesRequest>,
) -> Result<Json<GetInferencesResponse>, Error> {
    let database = app_state.get_delegating_database();
    let response = match request_tenant_scope(api_key_ext.as_deref(), admin_ext.as_deref()) {
        RequestTenantScope::Unrestricted => {
            list_inferences(&app_state.config, &database, request).await?
        }
        RequestTenantScope::Scoped { public_id } => {
            list_inferences_for_api_key(&app_state.config, &database, request, &public_id).await?
        }
    };
    Ok(Json(response))
}

pub async fn list_inferences(
    config: &Config,
    database: &impl InferenceQueries,
    request: ListInferencesRequest,
) -> Result<GetInferencesResponse, Error> {
    let params = request.as_list_inferences_params()?;
    list_inferences_with_params(config, database, &params).await
}

/// Like [`list_inferences`], but additionally restricts results to inferences
/// tagged with `tensorzero::api_key_public_id = api_key_public_id`, ANDed with
/// any caller-provided filters.
pub async fn list_inferences_for_api_key(
    config: &Config,
    database: &impl InferenceQueries,
    request: ListInferencesRequest,
    api_key_public_id: &str,
) -> Result<GetInferencesResponse, Error> {
    let mut params = request.as_list_inferences_params()?;
    let scope_filter = tenant_scope_filter(api_key_public_id);
    let filters = match params.filters {
        Some(caller_filters) => InferenceFilter::And {
            children: vec![scope_filter.clone(), caller_filters.clone()],
        },
        None => scope_filter,
    };
    params.filters = Some(&filters);
    list_inferences_with_params(config, database, &params).await
}

async fn list_inferences_with_params(
    config: &Config,
    database: &impl InferenceQueries,
    params: &ListInferencesParams<'_>,
) -> Result<GetInferencesResponse, Error> {
    let inferences_storage = database.list_inferences(config, params).await?;
    let inferences = inferences_storage
        .into_iter()
        .map(StoredInferenceDatabase::into_stored_inference)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(GetInferencesResponse { inferences })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SchemaData};
    use crate::db::inferences::{
        DEFAULT_INFERENCE_QUERY_LIMIT, InferenceOutputSource, MockInferenceQueries,
    };
    use crate::experimentation::ExperimentationConfigWithNamespaces;
    use crate::function::{FunctionConfig, FunctionConfigChat};
    use crate::inference::types::{ContentBlockChatOutput, StoredInput, Text};
    use crate::stored_inference::{
        StoredChatInferenceDatabase, StoredInference, StoredInferenceDatabase,
    };
    use crate::tool::{ToolCallConfigDatabaseInsert, ToolChoice};
    use std::collections::HashMap;
    use std::sync::Arc;
    use uuid::Uuid;

    /// Helper to create a test config with the functions registered
    fn create_test_config() -> Config {
        let mut config = Config::default();
        config.functions.insert(
            "test_function".to_string(),
            Arc::new(FunctionConfig::Chat(FunctionConfigChat {
                variants: Default::default(),
                schemas: SchemaData::default(),
                tools: vec![],
                tool_choice: ToolChoice::Auto,
                parallel_tool_calls: None,
                description: None,
                experimentation: ExperimentationConfigWithNamespaces::default(),
                all_explicit_templates_names: Default::default(),
                evaluators: HashMap::new(),
            })),
        );
        config
    }

    /// Helper to create a test inference (storage type for database)
    fn create_test_inference_database(id: Uuid) -> StoredInferenceDatabase {
        StoredInferenceDatabase::Chat(StoredChatInferenceDatabase {
            function_name: "test_function".to_string(),
            variant_name: "test_variant".to_string(),
            input: Some(StoredInput {
                system: None,
                messages: vec![],
            }),
            output: Some(vec![ContentBlockChatOutput::Text(Text {
                text: "test output".to_string(),
            })]),
            dispreferred_outputs: vec![],
            timestamp: chrono::Utc::now(),
            episode_id: Uuid::now_v7(),
            inference_id: id,
            tool_params: Some(ToolCallConfigDatabaseInsert::default()),
            tags: HashMap::new(),
            extra_body: Default::default(),
            inference_params: Default::default(),
            processing_time_ms: None,
            ttft_ms: None,
            snapshot_hash: None,
        })
    }

    // Tests for get_inferences()

    #[tokio::test]
    async fn test_get_inferences_with_valid_ids() {
        let config = create_test_config();
        let id1 = Uuid::now_v7();
        let id2 = Uuid::now_v7();
        let ids = vec![id1, id2];

        let inference1 = create_test_inference_database(id1);
        let inference2 = create_test_inference_database(id2);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(move |_, params| {
                // Verify correct parameters
                assert_eq!(params.ids, Some(ids.as_slice()));
                assert_eq!(params.output_source, InferenceOutputSource::Inference);
                assert_eq!(params.limit, u32::MAX);
                assert_eq!(params.offset, 0);
                assert_eq!(params.function_name, None);
                assert_eq!(params.variant_name, None);
                assert_eq!(params.episode_id, None);
                assert!(params.filters.is_none());
                assert!(params.order_by.is_none());
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf1 = inference1.clone();
                let inf2 = inference2.clone();
                Box::pin(async move { Ok(vec![inf1, inf2]) })
            });

        let request = GetInferencesRequest {
            ids: vec![id1, id2],
            function_name: None,
            output_source: InferenceOutputSource::Inference,
        };

        let result = get_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 2);
    }

    #[tokio::test]
    async fn test_get_inferences_with_empty_ids() {
        let config = create_test_config();
        let mut mock_clickhouse = MockInferenceQueries::new();

        // Should NOT call list_inferences when IDs are empty
        mock_clickhouse.expect_list_inferences().times(0);

        let request = GetInferencesRequest {
            ids: vec![],
            function_name: None,
            output_source: InferenceOutputSource::Inference,
        };

        let result = get_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 0);
    }

    #[tokio::test]
    async fn test_get_inferences_converts_to_wire_type() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = GetInferencesRequest {
            ids: vec![id],
            function_name: None,
            output_source: InferenceOutputSource::Inference,
        };

        let result = get_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        // Verify it returns StoredInference (wire type), not StoredInferenceDatabase
        assert_eq!(result.inferences.len(), 1);
        // Wire type should have the same basic properties
        let StoredInference::Chat(ref inference) = result.inferences[0] else {
            panic!("Expected Chat inference");
        };
        assert_eq!(inference.function_name, "test_function");
        assert_eq!(inference.variant_name, "test_variant");
        assert_eq!(inference.inference_id, id);
    }

    #[tokio::test]
    async fn test_get_inferences_uses_correct_params() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(move |_, params| {
                // Specifically verify limit and output_source
                assert_eq!(params.limit, u32::MAX, "Should use u32::MAX limit");
                assert_eq!(
                    params.output_source,
                    InferenceOutputSource::Demonstration,
                    "Should use Inference output source"
                );
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = GetInferencesRequest {
            ids: vec![id],
            function_name: None,
            output_source: InferenceOutputSource::Demonstration,
        };

        let result = get_inferences(&config, &mock_clickhouse, request).await;
        assert!(result.is_ok());
    }

    // Tests for list_inferences()

    #[tokio::test]
    async fn test_list_inferences_with_defaults() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(|_, params| {
                // Verify default pagination values
                assert_eq!(
                    params.limit, DEFAULT_INFERENCE_QUERY_LIMIT,
                    "Should enforce a default limit"
                );
                assert_eq!(params.ids, None);
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::Inference,
            ..Default::default()
        };

        let result = list_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }

    #[tokio::test]
    async fn test_list_inferences_with_custom_pagination() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(|_, params| {
                // Verify custom pagination values
                assert_eq!(params.limit, 50, "Should use custom limit");
                assert_eq!(params.offset, 100, "Should use custom offset");
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::Inference,
            limit: Some(50),
            offset: Some(100),
            ..Default::default()
        };

        let result = list_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }

    #[tokio::test]
    async fn test_list_inferences_with_filters() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let episode_id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let function_name = "test_function".to_string();
        let variant_name = "test_variant".to_string();

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(move |_, params| {
                // Verify filters are passed correctly
                assert_eq!(
                    params.function_name,
                    Some("test_function"),
                    "Should pass function_name"
                );
                assert_eq!(
                    params.variant_name,
                    Some("test_variant"),
                    "Should pass variant_name"
                );
                assert_eq!(
                    params.episode_id,
                    Some(&episode_id),
                    "Should pass episode_id"
                );
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            function_name: Some(function_name),
            variant_name: Some(variant_name),
            episode_id: Some(episode_id),
            output_source: InferenceOutputSource::Inference,
            ..Default::default()
        };

        let result = list_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }

    #[tokio::test]
    async fn test_list_inferences_with_order_by() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        use crate::db::clickhouse::query_builder::{OrderBy, OrderByTerm, OrderDirection};

        let order_by = vec![OrderBy {
            term: OrderByTerm::Timestamp,
            direction: OrderDirection::Desc,
        }];

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(move |_, params| {
                // Verify order_by is passed correctly
                assert!(params.order_by.is_some(), "Should have order_by");
                assert_eq!(params.order_by.unwrap().len(), 1);
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::Inference,
            order_by: Some(order_by),
            ..Default::default()
        };

        let result = list_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }

    #[tokio::test]
    async fn test_list_inferences_empty_results() {
        let config = create_test_config();

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .times(1)
            .returning(|_, _| Box::pin(async move { Ok(vec![]) }));

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::Inference,
            ..Default::default()
        };

        let result = list_inferences(&config, &mock_clickhouse, request)
            .await
            .unwrap();

        assert_eq!(result.inferences.len(), 0);
    }

    /// Helper to create a test inference with no output (as the DB would return for output_source: none)
    fn create_test_inference_database_no_output(id: Uuid) -> StoredInferenceDatabase {
        StoredInferenceDatabase::Chat(StoredChatInferenceDatabase {
            function_name: "test_function".to_string(),
            variant_name: "test_variant".to_string(),
            input: Some(StoredInput {
                system: None,
                messages: vec![],
            }),
            output: None,
            dispreferred_outputs: vec![],
            timestamp: chrono::Utc::now(),
            episode_id: Uuid::now_v7(),
            inference_id: id,
            tool_params: Some(ToolCallConfigDatabaseInsert::default()),
            tags: HashMap::new(),
            extra_body: Default::default(),
            inference_params: Default::default(),
            processing_time_ms: None,
            ttft_ms: None,
            snapshot_hash: None,
        })
    }

    #[tokio::test]
    async fn test_get_inferences_output_source_none() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database_no_output(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(|_, params| {
                assert_eq!(
                    params.output_source,
                    InferenceOutputSource::None,
                    "Should pass None output_source to DB"
                );
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = GetInferencesRequest {
            ids: vec![id],
            function_name: None,
            output_source: InferenceOutputSource::None,
        };

        let result = get_inferences(&config, &mock_clickhouse, request)
            .await
            .expect("output_source: None should succeed");

        assert_eq!(result.inferences.len(), 1);
        let StoredInference::Chat(ref inference) = result.inferences[0] else {
            panic!("Expected Chat inference");
        };
        assert!(
            inference.output.is_none(),
            "Output should be None when output_source is 'none'"
        );
        assert!(
            inference.dispreferred_outputs.is_empty(),
            "Dispreferred outputs should be empty when output_source is 'none'"
        );
    }

    #[tokio::test]
    async fn test_list_inferences_output_source_none() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database_no_output(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(|_, params| {
                assert_eq!(
                    params.output_source,
                    InferenceOutputSource::None,
                    "Should pass None output_source to DB"
                );
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::None,
            ..Default::default()
        };

        let result = list_inferences(&config, &mock_clickhouse, request)
            .await
            .expect("output_source: None should succeed");

        assert_eq!(result.inferences.len(), 1);
        let StoredInference::Chat(ref inference) = result.inferences[0] else {
            panic!("Expected Chat inference");
        };
        assert!(
            inference.output.is_none(),
            "Output should be None when output_source is 'none'"
        );
        assert!(
            inference.dispreferred_outputs.is_empty(),
            "Dispreferred outputs should be empty when output_source is 'none'"
        );
    }

    // ---- Tenant scoping (adversarial review M1) ----

    /// Asserts that `filter` is an equality tag filter on `key`.
    fn assert_tag_filter(filter: &InferenceFilter, key: &str, value: &str) {
        let InferenceFilter::Tag(TagFilter {
            key: filter_key,
            value: filter_value,
            comparison_operator,
        }) = filter
        else {
            panic!("Expected a tag filter, got {filter:?}");
        };
        assert_eq!(filter_key, key);
        assert_eq!(filter_value, value);
        assert_eq!(*comparison_operator, TagComparisonOperator::Equal);
    }

    #[tokio::test]
    async fn test_get_inferences_for_api_key_restricts_to_caller_tag() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let ids = vec![id];
        let inference = create_test_inference_database(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(move |_, params| {
                assert_eq!(params.ids, Some(ids.as_slice()));
                let Some(filter) = params.filters else {
                    panic!("Expected a tenant scope filter, got none");
                };
                assert_tag_filter(filter, API_KEY_PUBLIC_ID_TAG, "key-public-id");
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let result = get_inferences_for_api_key(
            &config,
            &mock_clickhouse,
            GetInferencesRequest {
                ids: vec![id],
                function_name: None,
                output_source: InferenceOutputSource::Inference,
            },
            "key-public-id",
        )
        .await
        .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }

    #[tokio::test]
    async fn test_list_inferences_for_api_key_restricts_to_caller_tag() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(|_, params| {
                // Without caller-provided filters, the tenant scope filter is
                // the only filter.
                let Some(filter) = params.filters else {
                    panic!("Expected a tenant scope filter, got none");
                };
                assert_tag_filter(filter, API_KEY_PUBLIC_ID_TAG, "key-public-id");
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::Inference,
            ..Default::default()
        };

        let result =
            list_inferences_for_api_key(&config, &mock_clickhouse, request, "key-public-id")
                .await
                .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }

    #[tokio::test]
    async fn test_list_inferences_for_api_key_and_combines_caller_filters() {
        let config = create_test_config();
        let id = Uuid::now_v7();
        let inference = create_test_inference_database(id);

        let user_filter = InferenceFilter::Tag(TagFilter {
            key: "my_tag".to_string(),
            value: "my_value".to_string(),
            comparison_operator: TagComparisonOperator::Equal,
        });

        let mut mock_clickhouse = MockInferenceQueries::new();
        mock_clickhouse
            .expect_list_inferences()
            .withf(move |_, params| {
                // The tenant scope filter must be ANDed with the caller's
                // filters, never replace them.
                let Some(InferenceFilter::And { children }) = params.filters else {
                    panic!("Expected an AND filter, got {:?}", params.filters);
                };
                assert_eq!(children.len(), 2);
                assert_tag_filter(&children[0], API_KEY_PUBLIC_ID_TAG, "key-public-id");
                assert_tag_filter(&children[1], "my_tag", "my_value");
                true
            })
            .times(1)
            .returning(move |_, _| {
                let inf = inference.clone();
                Box::pin(async move { Ok(vec![inf]) })
            });

        let request = ListInferencesRequest {
            output_source: InferenceOutputSource::Inference,
            filters: Some(user_filter),
            ..Default::default()
        };

        let result =
            list_inferences_for_api_key(&config, &mock_clickhouse, request, "key-public-id")
                .await
                .unwrap();

        assert_eq!(result.inferences.len(), 1);
    }
}
