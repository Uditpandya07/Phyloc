import { Link } from "react-router-dom";
import { useSession } from "../lib/session";
import { Page } from "../components/Shell";

const PLANS = [
  { id: "pro", name: "Pro", price: "$499", per: "a month", features: ["50,000 API lookups a month", "Standard integrations", "Email support"] },
  { id: "enterprise", name: "Enterprise", price: "Custom", per: "agreed with you", features: ["Unlimited API lookups", "Single sign-on and advanced audit trails", "Dedicated success manager", "Custom service agreement"] },
];

export default function Pricing() {
  const { user } = useSession();
  return (
    <Page title="Pricing" intro="Two plans, priced by how much you check" quickCheck={Boolean(user)}>
      <div className="plans">
        {PLANS.map((plan) => (
          <section key={plan.id} className={user?.plan === plan.id ? "plan is-yours" : "plan"}>
            <h2>{plan.name}</h2>
            <p className="plan-price">
              <strong>{plan.price}</strong> {plan.per}
            </p>
            <ul>
              {plan.features.map((feature) => (
                <li key={feature}>{feature}</li>
              ))}
            </ul>
            {user?.plan === plan.id && <p className="plan-yours">Your plan</p>}
            {!user && plan.id === "pro" && (
              <Link className="button button-primary" to="/?mode=register">
                Create an account
              </Link>
            )}
          </section>
        ))}
      </div>
    </Page>
  );
}
