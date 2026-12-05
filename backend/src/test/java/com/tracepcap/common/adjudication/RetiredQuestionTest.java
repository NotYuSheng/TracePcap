package com.tracepcap.common.adjudication;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.common.exception.FieldValidationException;
import org.junit.jupiter.api.Test;

/** The retired evidence-axis questions take no new overrides or evidence (#536). */
class RetiredQuestionTest {

  @Test
  void anAxisQuestionIsRefusedAndHostIdentityIsNot() {
    for (String q : AdjudicationOverrideController.RETIRED_QUESTIONS) {
      assertThatThrownBy(() -> AdjudicationOverrideController.requireAnswered(q))
          .isInstanceOf(FieldValidationException.class);
    }
    assertThatCode(() -> AdjudicationOverrideController.requireAnswered("host-identity")).doesNotThrowAnyException();
  }
}
