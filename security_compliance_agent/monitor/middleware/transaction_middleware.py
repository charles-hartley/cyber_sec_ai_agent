import time
import json
import uuid
import logging
from django.conf import settings
from django.utils.deprecation import MiddlewareMixin
from django.http.request import RawPostDataException
from monitor.models import Transaction

logger = logging.getLogger(__name__)

class TransactionMonitorMiddleware(MiddlewareMixin):
    """Middleware to monitor transactions in Django applications"""

    def process_request(self, request):
        """Initialize transaction tracking for the request"""
        request.transaction_start_time = time.time()
        request.transaction_id = uuid.uuid4().hex
    
    def process_response(self, request, response):
        """Process outgoing response and record transaction"""
        self._log_transaction(request, response.status_code)
        return response
    
    def process_exception(self, request, exception):
        """Ensure failed request are logged"""
        self._log_transaction(request, 500)
        logger.error(f"Request failed: {str(exception)}",exc_info=True)

        return None

    def _log_transaction(self, request, status_code):
        """Helper function to log transactions"""
        if not hasattr(request, "transaction_start_time"):
            return
        
        try:
            duration = time.time() - request.transaction_start_time
            user, session_id, ip_address = self._get_basic_info(request)
            request_body = self._determine_action(request)
            action = self._determine_action(request)

            Transaction.objects.create(
                transaction_id=request.transaction_id,
                user_id = user.id if user else None,
                transaction_type=f"{request.method}_REQUEST",
                resource_accessed=request.path,
                action_performed=self._determine_action(request),
                request_method=request.method,
                request_path=request.path,
                request_body=self._sanitize_data(request_body) if request_body else None,
                response_code=status_code,
                response_time=round(duration, 4),
                ip_address=ip_address,
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:512], #prevent overflow
                session_id=session_id,
                files_metadata=self._get_files_metadata(request),
            )
        except Exception as e:
            logger.error(f"Transaction logging failed: {str(e)}", exc_info=True)

    def _get_basic_info(self, request):
        """Extract common request information"""
        user = getattr(request, "user", None)
        user = user if (user and user.is_authenticated) else None

        session_id = None
        if hasattr(request, "session") and request.session.session_key:
            session_id = request.session.session_key

            return (
                user,
                session_id,
                self._get_client_ip(request)
            )
    
    def _get_request_body(self, request):
        """Safely extract and parse request body with size limits"""
        MAX_BODY_SIZE = 1024 * 1024 #1MB

        try:
            if request.method == "GET":
                return None
            
            content_type = getattr(request, "content_type", "") or ""

            if content_type.startswith("application/json"):
                if not hasattr(request, "body") or not request.body:
                    return None
                
                #Limit JSON processing size
                if len(request.body) > MAX_BODY_SIZE:
                    return {"error": "Payload too large"}
                
                try:
                    return json.loads(request.body.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    return{"error": "Invalid JSON"}
                
            elif request.method == "POST":
                #Handle form data with multiple values
                post_data ={k: v if len(v) > 1 else v[0] for k, v in request.POST.lists()}

                #Add basic file metadata
                if request.FILES:
                    post_data["__files__"] = [
                        {"name":f.name, "size": f.size, "type": f.content_type}
                        for f in request.FILES.values()
                    ]
                return post_data
        except RawPostDataException:
            return {"error": "Body already consumed"}
        except Exception as e:
            logger.warning(f"Body parsing failed: {str(e)}")
            return {"error": "Body processing error"}
    
    def _get_files_metadata(self, request):
        """Extract file upload metadata"""
        if not request.FILES:
            return None
        
        return [
            {
                "name": f.name,
                "size": f.size,
                "content_type": f.content_type
            }
            for f in request.FILES.values()
        ]
    
    def _determine_action(self, request):
        """Action detection using URL resolution"""
        try:
            #using django's URL resolution if possible
            if hasattr(request, "resolver_match"):
                view_name = request.resolver_match.view_name
                if view_name:
                    return view_name.split(".")[-1].upper()
                
            #fallback to path-based detection
            path = request.path.lower()
            method = request.method.upper()

            action_map = {
                "GET": {
                    "/login/": "LOGIN_FORM",
                    "/logout/": "LOGOUT_FORM",
                    "/list/": "LIST",
                    "": "LIST",
                },
                "POST": {
                    "/login/": "LOGIN",
                    "/logout/": "LOGOUT",
                },
            }

            return (
                action_map.get(method, {}).get(path, None)
                or f"{method}_ACTION"
            )
        
        except Exception as e:
            logger.warning(f"Action detection failed: {str(e)}")
            return "UNKNOWN"
    

    def _get_client_ip(self, request):
        """
        Get the real client IP address from request headers considering proxies
        Handling proxy chains properly
        """
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR", "")
        ips = [ip.strip() for ip in x_forwarded_for.split(",") if ip.strip()]

        if ips:
            return ips[0]
        
        return request.META.get("REMOTE_ADDR", "0.0.0.0")
    
    def _sanitize_data(self, data):
        """Sanitize sensitive data from request body"""
        sensitive_fields = settings.SENSITIVE_FIELDS

        def redact_value(key):
            key = str(key).lower()
            return any(sensitive in key for sensitive in sensitive_fields)
        
        if isinstance(data, dict):
            return {
                key: ("[REDACTED]" if redact_value(key)
                      else self._sanitize_data(value))
                for key, value in data.items()
            }
        elif isinstance(data, list):
            return [self._sanitize_data(item) for item in data]
        
        return data