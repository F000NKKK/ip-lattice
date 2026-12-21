use ip_lattice::UpperLayerError;
use ip_lattice::ipv6::ExtensionError;
use ip_lattice::reassembly::{
    FinalizeError, FragmentError, HeaderError, InsertError, RangeError, TimedError,
};
use std::error::Error;

#[test]
fn nested_errors_preserve_original_cause() {
    let error = FinalizeError::Header(HeaderError::Extension(ExtensionError::Truncated));
    let header = error.source().unwrap();
    assert!(header.downcast_ref::<HeaderError>().is_some());
    let extension = header.source().unwrap();
    assert!(matches!(
        extension.downcast_ref::<ExtensionError>(),
        Some(ExtensionError::Truncated)
    ));
    assert!(extension.source().is_none());

    let error = TimedError::Insert(InsertError::Overlap);
    assert!(matches!(
        error.source().unwrap().downcast_ref::<InsertError>(),
        Some(InsertError::Overlap)
    ));

    let error = FragmentError::Range(RangeError::Misaligned);
    assert!(matches!(
        error.source().unwrap().downcast_ref::<RangeError>(),
        Some(RangeError::Misaligned)
    ));

    let error = UpperLayerError::V6(ExtensionError::MisplacedHopByHop);
    assert!(matches!(
        error.source().unwrap().downcast_ref::<ExtensionError>(),
        Some(ExtensionError::MisplacedHopByHop)
    ));
}

#[test]
fn leaf_errors_have_messages_without_artificial_causes() {
    let errors: [&dyn Error; 7] = [
        &RangeError::Empty,
        &InsertError::Capacity,
        &TimedError::Expired,
        &FinalizeError::Incomplete,
        &HeaderError::Buffer,
        &UpperLayerError::Fragmented,
        &ExtensionError::Fragmented,
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
        assert!(error.source().is_none());
    }
}

#[test]
fn errors_support_question_mark_conversion() {
    fn decode() -> Result<(), Box<dyn Error>> {
        Err(RangeError::TooLarge)?;
        Ok(())
    }

    let error = decode().unwrap_err();
    assert!(matches!(
        error.downcast_ref::<RangeError>(),
        Some(RangeError::TooLarge)
    ));
}
